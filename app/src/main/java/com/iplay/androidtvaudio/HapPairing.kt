package com.iplay.androidtvaudio

import android.util.Log
import org.bouncycastle.crypto.agreement.X25519Agreement
import org.bouncycastle.crypto.generators.Ed25519KeyPairGenerator
import org.bouncycastle.crypto.generators.X25519KeyPairGenerator
import org.bouncycastle.crypto.params.Ed25519KeyGenerationParameters
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters
import org.bouncycastle.crypto.params.Ed25519PublicKeyParameters
import org.bouncycastle.crypto.params.HKDFParameters
import org.bouncycastle.crypto.params.X25519KeyGenerationParameters
import org.bouncycastle.crypto.params.X25519PrivateKeyParameters
import org.bouncycastle.crypto.params.X25519PublicKeyParameters
import org.bouncycastle.crypto.generators.HKDFBytesGenerator
import org.bouncycastle.crypto.digests.SHA512Digest
import org.bouncycastle.crypto.signers.Ed25519Signer
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * HAP (HomeKit Accessory Protocol) pairing engine for AirPlay 2.
 *
 * Handles the two-phase pairing sequence that macOS/iOS require before
 * the RTSP control channel is opened.
 *
 * ── Pair-Setup (POST /pair-setup) ──────────────────────────────────────────
 *   M1 → client: state=1, method=0
 *   M2 ← server: state=2, salt, publicKey(B)          [SRP challenge]
 *   M3 → client: state=3, publicKey(A), proof(M1)     [SRP response]
 *   M4 ← server: state=4, proof(M2)                   [SRP verification]
 *   M5 → client: state=5, encryptedData               [device identity exchange]
 *   M6 ← server: state=6, encryptedData               [server identity + signature]
 *
 * ── Pair-Verify (POST /pair-verify) ────────────────────────────────────────
 *   M1 → client: state=1, publicKey (X25519 ephemeral)
 *   M2 ← server: state=2, publicKey, encryptedData    [signed challenge]
 *   M3 → client: state=3, encryptedData               [client signature]
 *   M4 ← server: state=4                              [session established]
 *
 * After successful pair-verify, [consumeHapSessionKeys] returns the derived
 * ChaCha20-Poly1305 keys for the ongoing encrypted session (HAPSocket).
 *
 * Crypto stack (all via BouncyCastle):
 *   SRP-6a with 3072-bit group + SHA-512
 *   Ed25519   — long-term device identity key pair
 *   X25519    — ephemeral session key agreement
 *   HKDF      — SHA-512 based key derivation
 *   ChaCha20-Poly1305 — AEAD encryption (via JCE)
 */
class HapPairing(savedPrivateKey: ByteArray? = null) {

    private val TAG = "HapPairing"
    private val random = SecureRandom()

    // ── Long-term Ed25519 identity key pair (restored or generated once) ─────
    private val ltKeyPair: Pair<Ed25519PrivateKeyParameters, Ed25519PublicKeyParameters> =
        if (savedPrivateKey != null && savedPrivateKey.size == 32) {
            val priv = Ed25519PrivateKeyParameters(savedPrivateKey, 0)
            priv to priv.generatePublicKey()
        } else {
            generateEd25519KeyPair()
        }
    private val ltPrivate  get() = ltKeyPair.first
    private val ltPublic   get() = ltKeyPair.second

    /** 32-byte Ed25519 private key — persisted across restarts. */
    val privateKeyBytes: ByteArray get() = ltPrivate.encoded

    /** 32-byte Ed25519 public key — advertised as `pk` in mDNS and /info plist. */
    val publicKeyHex: String get() = ltPublic.encoded.toHexString()

    /**
     * Pairing UUID — the `pi` field from the /info plist and mDNS TXT record.
     * This is the "Accessory Pairing Identifier" used in pair-verify signatures
     * (NOT the MAC-format deviceId).  Matches the Python reference's `pairing_id`.
     */
    val pairingId: String get() = AirPlayUtils.generatePairingId(deviceId)

    // ── Pair-Setup state ──────────────────────────────────────────────────────
    private var srp: SrpServer? = null

    /** Ed25519 public key received from the client during transient pair-setup. */
    var clientLtPublicKey: ByteArray? = null

    // ── Pair-Verify state ─────────────────────────────────────────────────────
    private var serverEphemeralPrivate: X25519PrivateKeyParameters? = null
    private var serverEphemeralPublic:  X25519PublicKeyParameters?  = null
    private var verifySessionKey: ByteArray? = null
    private var rawSharedKey: ByteArray? = null   // raw X25519 output; used to derive HAP session keys
    private var clientEphPubBytes: ByteArray? = null  // stored from M1 for M3 signature verification

    /** Last X25519 shared secret, retained across M4 so RtspHandler can read it during SETUP. */
    @Volatile
    var lastSharedSecret: ByteArray? = null

    // ── HAP session keys (available after pair-verify completes) ──────────────
    /**
     * HAP session keys derived from the X25519 shared secret after pair-verify.
     * outKey = Control-Read-Encryption-Key  (accessory → controller)
     * inKey  = Control-Write-Encryption-Key (controller → accessory)
     */
    data class HapSessionKeys(val outKey: ByteArray, val inKey: ByteArray)

    private var pendingSessionKeys: HapSessionKeys? = null

    /**
     * Returns the HAP session keys and clears them.  Call once after the
     * pair-verify M4 response has been written to the socket, then use the
     * keys to wrap the socket with [HapSocket].
     */
    fun consumeHapSessionKeys(): HapSessionKeys? {
        val keys = pendingSessionKeys
        pendingSessionKeys = null
        return keys
    }

    // ── Device identifier (mDNS service name without spaces) ─────────────────
    var deviceId: String = AirPlayUtils.generateDeviceId("FireTV-001")

    // =========================================================================
    // Pair-Setup
    // =========================================================================

    /**
     * Entry point for every `POST /pair-setup` body.
     * Returns the binary response to write back to the client.
     *
     * Two modes are handled:
     *  • Transient pairing (AirPlay screen mirroring): client sends a raw 32-byte
     *    Ed25519 public key (Content-Type: application/octet-stream, no TLV8).
     *    Server responds with its own 32-byte Ed25519 public key.
     *  • Standard HAP SRP pairing (method=0): TLV8-encoded M1→M6 flow.
     */
    fun handlePairSetup(body: ByteArray): ByteArray {
        // Transient pairing detection: exactly 32 bytes with no TLV8 state field.
        // Standard HAP M1 is always ≥6 bytes of TLV8 (state=3B + method=3B) and
        // contains PUBLIC_KEY (type 0x03) only in M3 — never in a 32-byte flat payload.
        if (body.size == 32 && !body.hasTlvType(Tlv8.STATE)) {
            Log.d(TAG, "pair-setup transient: client Ed25519 key ${body.toHexString()}")
            clientLtPublicKey = body
            return ltPublic.encoded   // our 32-byte Ed25519 public key
        }

        val tlv   = Tlv8.decode(body)
        val state = tlv[Tlv8.STATE]?.firstOrNull()?.toInt() ?: 0
        Log.d(TAG, "pair-setup state=$state")

        return when (state) {
            0, 1 -> pairSetupM2(tlv)  // 0 = no state field sent by macOS (AirPlay); 1 = standard HAP M1
            3 -> pairSetupM4(tlv)
            5 -> pairSetupM6(tlv)
            else -> {
                Log.w(TAG, "pair-setup unexpected state $state")
                Tlv8.stateAndError(state + 1, Tlv8.ERROR_UNKNOWN)
            }
        }
    }

    /** M2: respond to client's SRP initiation with salt + server public key B. */
    private fun pairSetupM2(tlv: Map<Int, ByteArray>): ByteArray {
        srp = SrpServer()
        val (salt, B) = srp!!.generateChallenge()
        return Tlv8.encode(mapOf(
            Tlv8.STATE      to byteArrayOf(2),
            Tlv8.SALT       to salt,
            Tlv8.PUBLIC_KEY to B
        ))
    }

    /** M4: verify the client's SRP proof (A, M1), return server proof M2. */
    private fun pairSetupM4(tlv: Map<Int, ByteArray>): ByteArray {
        val A  = tlv[Tlv8.PUBLIC_KEY] ?: return Tlv8.stateAndError(4, Tlv8.ERROR_AUTHENTICATION)
        val M1 = tlv[Tlv8.PROOF]      ?: return Tlv8.stateAndError(4, Tlv8.ERROR_AUTHENTICATION)

        val M2 = srp?.verifyProof(A, M1) ?: return Tlv8.stateAndError(4, Tlv8.ERROR_AUTHENTICATION)
        return Tlv8.encode(mapOf(
            Tlv8.STATE to byteArrayOf(4),
            Tlv8.PROOF to M2
        ))
    }

    /**
     * M6: decrypt the client's device identity, then respond with our own
     * signed identity (encrypted with the same SRP-derived key).
     */
    private fun pairSetupM6(tlv: Map<Int, ByteArray>): ByteArray {
        val sessionKey = srp?.getSessionKey()
            ?: return Tlv8.stateAndError(6, Tlv8.ERROR_AUTHENTICATION)
        val encryptedData = tlv[Tlv8.ENCRYPTED_DATA]
            ?: return Tlv8.stateAndError(6, Tlv8.ERROR_AUTHENTICATION)

        // Derive 32-byte encryption key via HKDF (HAP spec §5.6.6.1)
        val encKey = hkdf(sessionKey, "Pair-Setup-Encrypt-Salt", "Pair-Setup-Encrypt-Info", 32)

        // Decrypt client's M5 payload (ChaCha20-Poly1305)
        val decrypted = chacha20Decrypt(encKey, "PS-Msg05", encryptedData)
            ?: return Tlv8.stateAndError(6, Tlv8.ERROR_AUTHENTICATION)

        // (We accept any client identity — no stored pairing list)
        Log.d(TAG, "pair-setup M5 decrypted ${decrypted.size} bytes (client identity accepted)")

        // Build our M6 response: sign our public key + identifier
        // Use pairingId (pi UUID) — the HAP "Accessory Pairing Identifier", not the MAC deviceId.
        val sigKey     = hkdf(sessionKey, "Pair-Setup-Accessory-Sign-Salt", "Pair-Setup-Accessory-Sign-Info", 32)
        val idBytes    = pairingId.toByteArray(Charsets.UTF_8)
        val pubBytes   = ltPublic.encoded
        val sigMessage = sigKey + idBytes + pubBytes
        val signature  = ed25519Sign(sigMessage)

        val innerTlv = Tlv8.encode(mapOf(
            Tlv8.IDENTIFIER to idBytes,   // pairingId (pi UUID)
            Tlv8.PUBLIC_KEY to pubBytes,
            Tlv8.SIGNATURE  to signature
        ))
        val encryptedM6 = chacha20Encrypt(encKey, "PS-Msg06", innerTlv)

        return Tlv8.encode(mapOf(
            Tlv8.STATE          to byteArrayOf(6),
            Tlv8.ENCRYPTED_DATA to encryptedM6
        ))
    }

    // =========================================================================
    // Pair-Verify
    // =========================================================================

    /**
     * Entry point for every `POST /pair-verify` body.
     * Returns the binary response.
     *
     * Two modes:
     *  • Raw transient (AirPlay screen mirroring): client sends/receives flat binary
     *    with a 4-byte [state, 0, 0, 0] header prefix — no TLV8 wrapping.
     *  • Standard HAP: TLV8-encoded M1/M3 with STATE field.
     */
    fun handlePairVerify(body: ByteArray, isRaw: Boolean = false): ByteArray {
        // Raw/transient path: caller passes isRaw=true when Content-Type is application/octet-stream.
        // Never infer this from the body — the random X25519 key can accidentally contain 0x06
        // (the STATE TLV tag) as its first byte, causing hasTlvType to return a false positive.
        if (isRaw) {
            val state = if (body.isNotEmpty()) body[0].toInt() and 0xFF else 0
            Log.d(TAG, "pair-verify raw state=$state (${body.size} bytes)")
            return pairVerifyRaw(state, body)
        }

        val tlv   = Tlv8.decode(body)
        val state = tlv[Tlv8.STATE]?.firstOrNull()?.toInt() ?: 0
        Log.d(TAG, "pair-verify TLV8 state=$state")

        return when (state) {
            1 -> pairVerifyM2(tlv)
            3 -> pairVerifyM4(tlv)
            else -> {
                Log.w(TAG, "pair-verify unexpected state $state")
                Tlv8.stateAndError(state + 1, Tlv8.ERROR_UNKNOWN)
            }
        }
    }

    // =========================================================================
    // Pair-Verify (raw / transient format)
    // =========================================================================

    /**
     * Raw pair-verify state machine (AirPlay screen mirroring / transient pairing).
     *
     * Two round-trips (matches RPiPlay / AirPlay 1-style transient path):
     *   M1 (state=1): [01 00 00 00][client_x25519_eph:32][client_ed25519_lt:32] = 68 B
     *   M2           : [server_x25519_eph:32][AES-CTR encrypted sig:64]         = 96 B
     *   M3 (state=0) : [00 00 00 00][AES-CTR encrypted client sig:64]           = 68 B
     *   M4           : empty (200 OK)
     */
    private fun pairVerifyRaw(state: Int, body: ByteArray): ByteArray {
        return when (state) {
            1 -> pairVerifyRawM2(body)
            0 -> pairVerifyRawM4(body)
            else -> {
                Log.w(TAG, "pair-verify raw unexpected state $state")
                ByteArray(0)
            }
        }
    }

    /**
     * M2: server sends its X25519 eph pub + AES-128-CTR encrypted Ed25519 signature.
     *
     * Wire format: [server_x25519_eph:32][AES-CTR(server_ed25519_sig):64] = 96 bytes
     *
     * Signed message: serverEphPub(32) + clientEphPub(32) = 64 bytes (no pairingId)
     * AES key : SHA512("Pair-Verify-AES-Key" || sharedSecret)[0:16]
     * AES IV  : SHA512("Pair-Verify-AES-IV"  || sharedSecret)[0:16]
     */
    private fun pairVerifyRawM2(body: ByteArray): ByteArray {
        if (body.size < 68) {
            Log.w(TAG, "pair-verify raw M1 too short: ${body.size}")
            return ByteArray(0)
        }

        val clientEph = body.sliceArray(4 until 36)   // client X25519 eph pub (32B)
        clientEphPubBytes = clientEph

        // Generate server X25519 ephemeral key pair
        val gen = X25519KeyPairGenerator()
        gen.init(X25519KeyGenerationParameters(random))
        val kp = gen.generateKeyPair()
        serverEphemeralPrivate = kp.private as X25519PrivateKeyParameters
        serverEphemeralPublic  = kp.public  as X25519PublicKeyParameters
        val serverEph = serverEphemeralPublic!!.encoded

        // X25519 DH → raw shared secret (32 bytes)
        val agreement = X25519Agreement()
        agreement.init(serverEphemeralPrivate)
        val sharedSecret = ByteArray(agreement.agreementSize)
        agreement.calculateAgreement(X25519PublicKeyParameters(clientEph, 0), sharedSecret, 0)
        rawSharedKey = sharedSecret
        lastSharedSecret = sharedSecret.copyOf()

        // Sign serverEphPub + clientEphPub (no pairingId for AirPlay transient path)
        val sigMsg    = serverEph + clientEph
        val signature = ed25519Sign(sigMsg)  // 64 bytes

        // Encrypt signature with AES-128-CTR
        // Key = SHA512("Pair-Verify-AES-Key" || sharedSecret)[0:16]
        // IV  = SHA512("Pair-Verify-AES-IV"  || sharedSecret)[0:16]
        val aesKey       = sha512("Pair-Verify-AES-Key".toByteArray(Charsets.UTF_8) + sharedSecret).copyOf(16)
        val aesIv        = sha512("Pair-Verify-AES-IV".toByteArray(Charsets.UTF_8) + sharedSecret).copyOf(16)
        val encryptedSig = aesCtrEncrypt(aesKey, aesIv, signature)  // 64 bytes

        val response = serverEph + encryptedSig   // 96 bytes total
        Log.d(TAG, "pair-verify raw M2: ${response.size} bytes")
        return response
    }

    /**
     * M4: verifies the client's AES-CTR-encrypted Ed25519 signature from M3 (state=0).
     *
     * Client signs clientEphPub + serverEphPub using the SECOND half of the keystream
     * (first 64 bytes are skipped — matches RPiPlay's "fake round" offset).
     */
    private fun pairVerifyRawM4(body: ByteArray): ByteArray {
        if (body.size < 68) {
            Log.w(TAG, "pair-verify raw M3 too short: ${body.size}")
            return ByteArray(0)
        }
        val shared      = rawSharedKey ?: run { Log.w(TAG, "M3 with no shared key"); return ByteArray(0) }
        val serverEph   = serverEphemeralPublic?.encoded ?: return ByteArray(0)
        val clientEph   = clientEphPubBytes ?: return ByteArray(0)
        val clientLtPub = clientLtPublicKey ?: run { Log.w(TAG, "M3 with no client lt pub"); return ByteArray(0) }

        val encClientSig = body.sliceArray(4 until 68)

        val aesKey = sha512("Pair-Verify-AES-Key".toByteArray(Charsets.UTF_8) + shared).copyOf(16)
        val aesIv  = sha512("Pair-Verify-AES-IV".toByteArray(Charsets.UTF_8) + shared).copyOf(16)

        // Advance keystream past the server's 64-byte signature (fake round) before decrypting client sig
        val dummy  = ByteArray(64)
        aesCtrEncrypt(aesKey, aesIv, dummy)   // discarded — advances internal counter by 4 blocks
        // Decrypt using the NEXT 64 bytes of keystream (blocks 4-7)
        // AES-CTR stateless: use counter offset = 4 (64 bytes / 16-byte block size)
        val clientSig = aesCtrDecryptOffset(aesKey, aesIv, encClientSig, offsetBlocks = 4)

        // Verify Ed25519 signature on clientEphPub + serverEphPub
        val sigMsg   = clientEph + serverEph
        val verifier = Ed25519Signer()
        verifier.init(false, Ed25519PublicKeyParameters(clientLtPub, 0))
        verifier.update(sigMsg, 0, sigMsg.size)
        val ok = verifier.verifySignature(clientSig)
        Log.d(TAG, "pair-verify raw M4: client signature ${if (ok) "OK" else "FAILED"}")

        rawSharedKey      = null
        clientEphPubBytes = null
        return ByteArray(0)
    }

    /**
     * M2: generate server ephemeral X25519 key, compute shared secret,
     * return our signed challenge encrypted with the derived session key.
     */
    private fun pairVerifyM2(tlv: Map<Int, ByteArray>): ByteArray {
        val clientEphPubBytes = tlv[Tlv8.PUBLIC_KEY]
            ?: return Tlv8.stateAndError(2, Tlv8.ERROR_AUTHENTICATION)

        // Generate server ephemeral X25519 key pair
        val gen = X25519KeyPairGenerator()
        gen.init(X25519KeyGenerationParameters(random))
        val kp = gen.generateKeyPair()
        serverEphemeralPrivate = kp.private  as X25519PrivateKeyParameters
        serverEphemeralPublic  = kp.public   as X25519PublicKeyParameters
        val serverEphPubBytes  = serverEphemeralPublic!!.encoded

        // X25519 Diffie-Hellman: shared secret
        val agreement = X25519Agreement()
        agreement.init(serverEphemeralPrivate)
        val sharedSecret = ByteArray(agreement.agreementSize)
        agreement.calculateAgreement(
            X25519PublicKeyParameters(clientEphPubBytes, 0),
            sharedSecret, 0
        )

        // Derive session key for this verify exchange
        rawSharedKey     = sharedSecret.copyOf()
        lastSharedSecret = sharedSecret.copyOf()
        verifySessionKey = hkdf(sharedSecret, "Pair-Verify-Encrypt-Salt", "Pair-Verify-Encrypt-Info", 32)

        // Sign accessoryInfo = serverEphPub + pairingId (pi UUID) + clientEphPub
        val idBytes       = pairingId.toByteArray(Charsets.UTF_8)
        val accessoryInfo = serverEphPubBytes + idBytes + clientEphPubBytes
        val signature     = ed25519Sign(accessoryInfo)

        // Encrypt { IDENTIFIER, SIGNATURE } with verifySessionKey
        val innerTlv = Tlv8.encode(mapOf(
            Tlv8.IDENTIFIER to idBytes,   // pairingId (pi UUID)
            Tlv8.SIGNATURE  to signature
        ))
        val encrypted = chacha20Encrypt(verifySessionKey!!, "PV-Msg02", innerTlv)

        return Tlv8.encode(mapOf(
            Tlv8.STATE          to byteArrayOf(2),
            Tlv8.PUBLIC_KEY     to serverEphPubBytes,
            Tlv8.ENCRYPTED_DATA to encrypted
        ))
    }

    /**
     * M4: decrypt + verify the client's signed challenge, complete pairing.
     */
    private fun pairVerifyM4(tlv: Map<Int, ByteArray>): ByteArray {
        val key           = verifySessionKey
            ?: return Tlv8.stateAndError(4, Tlv8.ERROR_AUTHENTICATION)
        val encryptedData = tlv[Tlv8.ENCRYPTED_DATA]
            ?: return Tlv8.stateAndError(4, Tlv8.ERROR_AUTHENTICATION)

        val decrypted = chacha20Decrypt(key, "PV-Msg03", encryptedData)
            ?: return Tlv8.stateAndError(4, Tlv8.ERROR_AUTHENTICATION)

        // Accept the client identity (no stored peer list)
        Log.d(TAG, "pair-verify M3 accepted — session established")
        verifySessionKey = null   // consumed
        deriveHapSessionKeys()
        return Tlv8.stateOnly(4)
    }

    // =========================================================================
    // HAP session key derivation
    // =========================================================================

    /**
     * Derives the ongoing HAP session keys from the raw X25519 shared secret
     * and stores them in [pendingSessionKeys] for [consumeHapSessionKeys].
     *
     * Keys per HAP spec §6.5.2:
     *   outKey = HKDF("Control-Salt", "Control-Read-Encryption-Key")  → accessory sends
     *   inKey  = HKDF("Control-Salt", "Control-Write-Encryption-Key") → accessory receives
     */
    private fun deriveHapSessionKeys() {
        val sk = rawSharedKey ?: run {
            Log.w(TAG, "deriveHapSessionKeys: rawSharedKey is null — no HAP session")
            return
        }
        val outKey = hkdf(sk, "Control-Salt", "Control-Read-Encryption-Key",  32)
        val inKey  = hkdf(sk, "Control-Salt", "Control-Write-Encryption-Key", 32)
        pendingSessionKeys = HapSessionKeys(outKey, inKey)
        rawSharedKey = null
        Log.d(TAG, "HAP session keys derived — socket upgrade pending")
    }

    // =========================================================================
    // Crypto helpers
    // =========================================================================

    /** HKDF-SHA512: derive [length] bytes from [ikm] with given salt and info strings. */
    private fun hkdf(ikm: ByteArray, salt: String, info: String, length: Int): ByteArray {
        val gen = HKDFBytesGenerator(SHA512Digest())
        gen.init(HKDFParameters(
            ikm,
            salt.toByteArray(Charsets.UTF_8),
            info.toByteArray(Charsets.UTF_8)
        ))
        return ByteArray(length).also { gen.generateBytes(it, 0, length) }
    }

    /**
     * ChaCha20-Poly1305 encrypt.
     * The nonce is 12 bytes: 4 zero bytes + 8-char ASCII tag.
     */
    private fun chacha20Encrypt(key: ByteArray, nonceTag: String, plaintext: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("ChaCha20-Poly1305")
        cipher.init(
            Cipher.ENCRYPT_MODE,
            SecretKeySpec(key, "ChaCha20"),
            IvParameterSpec(buildNonce(nonceTag))
        )
        return cipher.doFinal(plaintext)
    }

    /**
     * ChaCha20-Poly1305 decrypt. Returns null if authentication tag fails.
     */
    private fun chacha20Decrypt(key: ByteArray, nonceTag: String, ciphertext: ByteArray): ByteArray? {
        return try {
            val cipher = Cipher.getInstance("ChaCha20-Poly1305")
            cipher.init(
                Cipher.DECRYPT_MODE,
                SecretKeySpec(key, "ChaCha20"),
                IvParameterSpec(buildNonce(nonceTag))
            )
            cipher.doFinal(ciphertext)
        } catch (e: Exception) {
            Log.w(TAG, "ChaCha20 decrypt failed: ${e.message}")
            null
        }
    }

    /** Builds a 12-byte nonce: 4 zero bytes + first 8 ASCII bytes of the tag. */
    private fun buildNonce(tag: String): ByteArray {
        val bytes = tag.toByteArray(Charsets.UTF_8)
        val nonce = ByteArray(12)
        val src = bytes.copyOf(8)  // pads with zeros if shorter, truncates if longer
        src.copyInto(nonce, destinationOffset = 4)
        return nonce
    }

    /** SHA-512 hash. */
    private fun sha512(data: ByteArray): ByteArray =
        java.security.MessageDigest.getInstance("SHA-512").digest(data)

    /** AES-128-CTR encrypt (also used for decrypt — CTR is symmetric). */
    private fun aesCtrEncrypt(key: ByteArray, iv: ByteArray, data: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("AES/CTR/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), IvParameterSpec(iv))
        return cipher.doFinal(data)
    }

    /**
     * AES-128-CTR decrypt starting at a block offset into the keystream.
     * Used to skip the first [offsetBlocks] × 16-byte blocks (the "fake round" in RPiPlay).
     * AES-CTR counter is big-endian, wrapping. We increment the last bytes of the IV.
     */
    private fun aesCtrDecryptOffset(key: ByteArray, iv: ByteArray, data: ByteArray, offsetBlocks: Int): ByteArray {
        // Increment the IV counter by offsetBlocks (big-endian 128-bit add)
        val offsetIv = iv.copyOf()
        var carry = offsetBlocks
        for (i in 15 downTo 0) {
            carry += offsetIv[i].toInt() and 0xFF
            offsetIv[i] = (carry and 0xFF).toByte()
            carry = carry shr 8
            if (carry == 0) break
        }
        val cipher = Cipher.getInstance("AES/CTR/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), IvParameterSpec(offsetIv))
        return cipher.doFinal(data)
    }

    /** Ed25519-sign using our long-term private key. */
    private fun ed25519Sign(message: ByteArray): ByteArray {
        val signer = Ed25519Signer()
        signer.init(true, ltPrivate)
        signer.update(message, 0, message.size)
        return signer.generateSignature()
    }

    /** Generate a new Ed25519 key pair. */
    private fun generateEd25519KeyPair(): Pair<Ed25519PrivateKeyParameters, Ed25519PublicKeyParameters> {
        val gen = Ed25519KeyPairGenerator()
        gen.init(Ed25519KeyGenerationParameters(random))
        val kp = gen.generateKeyPair()
        return kp.private as Ed25519PrivateKeyParameters to kp.public as Ed25519PublicKeyParameters
    }

    // ── Extension ─────────────────────────────────────────────────────────────

    private fun ByteArray.toHexString(): String =
        joinToString("") { "%02x".format(it) }

    /** Returns true if this byte array contains a TLV8 entry with the given type. */
    private fun ByteArray.hasTlvType(type: Int): Boolean {
        var i = 0
        while (i + 1 < size) {
            val t = this[i].toInt() and 0xFF
            val l = this[i + 1].toInt() and 0xFF
            if (t == type) return true
            i += 2 + l
        }
        return false
    }
}
