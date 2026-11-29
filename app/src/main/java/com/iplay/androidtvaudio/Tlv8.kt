package com.iplay.androidtvaudio

/**
 * TLV8 (Type-Length-Value) encoder / decoder.
 *
 * Each TLV item:  [type: 1 byte][length: 1 byte][value: 0–255 bytes]
 *
 * Items larger than 255 bytes are automatically fragmented into multiple
 * consecutive entries with the same type tag.  The decoder re-assembles
 * consecutive same-type items into a single ByteArray.
 *
 * Used exclusively for HAP pair-setup and pair-verify binary payloads.
 */
object Tlv8 {

    // ── Type constants (HAP spec §5) ──────────────────────────────────────────
    const val METHOD         = 0x00   // pairing method (1 byte)
    const val IDENTIFIER     = 0x01   // device identifier (UTF-8)
    const val SALT           = 0x02   // SRP salt (16 random bytes)
    const val PUBLIC_KEY     = 0x03   // SRP B / Ed25519 / X25519 public key
    const val PROOF          = 0x04   // SRP M1 / M2 proof
    const val ENCRYPTED_DATA = 0x05   // ChaCha20-Poly1305 encrypted payload
    const val STATE          = 0x06   // protocol step (0x01–0x06)
    const val ERROR          = 0x07   // error code (1 byte)
    const val RETRY_DELAY    = 0x08   // seconds to wait before retry
    const val CERTIFICATE    = 0x09   // X.509 certificate
    const val SIGNATURE      = 0x0A   // Ed25519 signature (64 bytes)
    const val PERMISSIONS    = 0x0B   // bit flags
    const val FRAGMENT_DATA  = 0x0C   // fragmented data (not used here)
    const val FRAGMENT_LAST  = 0x0D   // last fragment (not used here)
    const val SEPARATOR      = 0xFF   // end-of-item separator

    // ── Error codes ───────────────────────────────────────────────────────────
    const val ERROR_UNKNOWN        = 0x01
    const val ERROR_AUTHENTICATION = 0x02
    const val ERROR_BACKOFF        = 0x03
    const val ERROR_MAX_PEERS      = 0x04
    const val ERROR_MAX_TRIES      = 0x05
    const val ERROR_UNAVAILABLE    = 0x06
    const val ERROR_BUSY           = 0x07

    // ── Decoder ───────────────────────────────────────────────────────────────

    /**
     * Decodes a TLV8 byte array into a map from type → value.
     * Consecutive items with the same type are concatenated (fragmentation).
     */
    fun decode(data: ByteArray): Map<Int, ByteArray> {
        val result   = LinkedHashMap<Int, ByteArray>()
        var i = 0
        while (i + 1 < data.size) {
            val type   = data[i++].toInt() and 0xFF
            val length = data[i++].toInt() and 0xFF
            val end    = minOf(i + length, data.size)
            val value  = data.copyOfRange(i, end)
            i = end

            result[type] = result[type]?.let { it + value } ?: value
        }
        return result
    }

    // ── Encoder ───────────────────────────────────────────────────────────────

    /** Encodes a map of type → value into a TLV8 byte array. */
    fun encode(items: Map<Int, ByteArray>): ByteArray {
        val out = mutableListOf<Byte>()
        for ((type, value) in items) {
            encodeItem(type, value, out)
        }
        return out.toByteArray()
    }

    private fun encodeItem(type: Int, value: ByteArray, out: MutableList<Byte>) {
        if (value.isEmpty()) {
            // Zero-length item — still emit header
            out.add(type.toByte())
            out.add(0x00)
            return
        }
        var offset = 0
        while (offset < value.size) {
            val chunkSize = minOf(255, value.size - offset)
            out.add(type.toByte())
            out.add(chunkSize.toByte())
            for (j in offset until offset + chunkSize) out.add(value[j])
            offset += chunkSize
        }
    }

    // ── Convenience builders ──────────────────────────────────────────────────

    fun stateOnly(state: Int): ByteArray =
        encode(mapOf(STATE to byteArrayOf(state.toByte())))

    fun stateAndError(state: Int, error: Int): ByteArray =
        encode(mapOf(
            STATE to byteArrayOf(state.toByte()),
            ERROR to byteArrayOf(error.toByte())
        ))
}
