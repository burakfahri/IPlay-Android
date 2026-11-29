package com.iplay.androidtvaudio

import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.Base64
import kotlin.math.abs
import kotlin.math.sin

/**
 * FairPlay 3 setup and AES key decryption handler for AirPlay screen mirroring.
 *
 * Two-round exchange:
 *   Round 1: 16-byte request  → 142-byte reply (static table keyed by req[14])
 *   Round 2: 164-byte request → 32-byte reply  (fp_header + req[144:164])
 *
 * The 164-byte keyMsg from round 2 is stored and used by [playfair_decrypt] / [decrypt]
 * to decrypt the 72-byte ekey received in AirPlay 2 SETUP into a 16-byte AES key.
 */
class FairPlay {

    var keyMsg: ByteArray? = null   // 164-byte keymsg from round 2

    fun setup(req: ByteArray): ByteArray? {
        if (req.size != 16) return null
        if (req[4] != 0x03.toByte()) return null   // unsupported FairPlay version
        val mode = req[14].toInt() and 0xFF
        if (mode >= REPLY_MESSAGES.size) return null
        return REPLY_MESSAGES[mode].copyOf()
    }

    fun handshake(req: ByteArray): ByteArray? {
        if (req.size != 164) return null
        if (req[4] != 0x03.toByte()) return null
        keyMsg = req.copyOf()
        // Response = fp_header (12 bytes) + req[144:164] (20 bytes) = 32 bytes
        return FP_HEADER + req.copyOfRange(144, 164)
    }

    /**
     * Decrypts the 72-byte [ekey] using the stored 164-byte [keyMsg] from fp-setup round 2.
     * Returns the 16-byte AES key, or null if [keyMsg] is unavailable or inputs are invalid.
     */
    fun decrypt(ekey: ByteArray): ByteArray? {
        val msg = keyMsg
        if (msg == null || msg.size != 164 || ekey.size != 72) return null
        return playfair_decrypt(msg, ekey)
    }

    /**
     * Full PlayFair decryption (ported from playfair: omg_hax.c, sap_hash.c, modified_md5.c, hand_garble.c).
     * Decrypts a 72-byte [ekey] using the 164-byte [keyMsg] from fp-setup round 2, returning the 16-byte AES key.
     */
    @Suppress("FunctionName")
    fun playfair_decrypt(keyMsg: ByteArray, ekey: ByteArray): ByteArray {
        require(keyMsg.size == 164) { "keyMsg must be 164 bytes" }
        require(ekey.size == 72) { "ekey must be 72 bytes" }

        val chunk1 = ekey.copyOfRange(16, 32)
        val chunk2 = ekey.copyOfRange(56, 72)
        val blockIn = ByteArray(16)
        val sapKey = ByteArray(16)
        val keySchedule = Array(11) { IntArray(4) }

        generateSessionKey(DEFAULT_SAP, keyMsg, sapKey)
        generateKeySchedule(sapKey, keySchedule)
        zXor(chunk2, blockIn, 1)
        cycle(blockIn, keySchedule)

        val keyOut = ByteArray(16)
        for (i in 0 until 16) {
            keyOut[i] = (blockIn[i].toInt() xor chunk1[i].toInt()).toByte()
        }
        xXor(keyOut, keyOut, 1)
        zXor(keyOut, keyOut, 1)
        return keyOut
    }

    // ── PlayFair core routines (omg_hax.c) ───────────────────────────────────

    private fun xorBlocks(a: ByteArray, aOff: Int, b: ByteArray, bOff: Int, out: ByteArray, outOff: Int) {
        for (i in 0 until 16) {
            out[outOff + i] = (a[aOff + i].toInt() xor b[bOff + i].toInt()).toByte()
        }
    }

    private fun zXor(input: ByteArray, out: ByteArray, blocks: Int) {
        for (j in 0 until blocks) {
            for (i in 0 until 16) {
                out[j * 16 + i] = (input[j * 16 + i].toInt() xor Z_KEY[i].toInt()).toByte()
            }
        }
    }

    private fun xXor(input: ByteArray, out: ByteArray, blocks: Int) {
        for (j in 0 until blocks) {
            for (i in 0 until 16) {
                out[j * 16 + i] = (input[j * 16 + i].toInt() xor X_KEY[i].toInt()).toByte()
            }
        }
    }

    private fun tXor(input: ByteArray, out: ByteArray) {
        for (i in 0 until 16) {
            out[i] = (input[i].toInt() xor T_KEY[i].toInt()).toByte()
        }
    }

    private fun tableS1At(i: Int, idx: Int): Int =
        TABLE_S1[(((31 * i) % 0x28) shl 8) + idx].toInt() and 0xFF

    private fun messageTableAt(i: Int, idx: Int): Int =
        TABLE_S2[(((97 * i) % 144) shl 8) + idx].toInt() and 0xFF

    private fun permuteTable2At(i: Int, idx: Int): Int =
        TABLE_S4[(((71 * i) % 144) shl 8) + idx].toInt() and 0xFF

    private fun permuteBlock1(block: ByteArray) {
        block[0] = TABLE_S3[block[0].toInt() and 0xFF]
        block[4] = TABLE_S3[0x400 + (block[4].toInt() and 0xFF)]
        block[8] = TABLE_S3[0x800 + (block[8].toInt() and 0xFF)]
        block[12] = TABLE_S3[0xc00 + (block[12].toInt() and 0xFF)]

        var tmp = block[13]
        block[13] = TABLE_S3[0x100 + (block[9].toInt() and 0xFF)]
        block[9] = TABLE_S3[0xd00 + (block[5].toInt() and 0xFF)]
        block[5] = TABLE_S3[0x900 + (block[1].toInt() and 0xFF)]
        block[1] = TABLE_S3[0x500 + (tmp.toInt() and 0xFF)]

        tmp = block[2]
        block[2] = TABLE_S3[0xa00 + (block[10].toInt() and 0xFF)]
        block[10] = TABLE_S3[0x200 + (tmp.toInt() and 0xFF)]
        tmp = block[6]
        block[6] = TABLE_S3[0xe00 + (block[14].toInt() and 0xFF)]
        block[14] = TABLE_S3[0x600 + (tmp.toInt() and 0xFF)]

        tmp = block[3]
        block[3] = TABLE_S3[0xf00 + (block[7].toInt() and 0xFF)]
        block[7] = TABLE_S3[0x300 + (block[11].toInt() and 0xFF)]
        block[11] = TABLE_S3[0x700 + (block[15].toInt() and 0xFF)]
        block[15] = TABLE_S3[0xb00 + (tmp.toInt() and 0xFF)]
    }

    private fun permuteBlock2(block: ByteArray, round: Int) {
        val r = round * 16
        block[0] = permuteTable2At(r + 0, block[0].toInt() and 0xFF).toByte()
        block[4] = permuteTable2At(r + 4, block[4].toInt() and 0xFF).toByte()
        block[8] = permuteTable2At(r + 8, block[8].toInt() and 0xFF).toByte()
        block[12] = permuteTable2At(r + 12, block[12].toInt() and 0xFF).toByte()

        var tmp = block[13]
        block[13] = permuteTable2At(r + 13, block[9].toInt() and 0xFF).toByte()
        block[9] = permuteTable2At(r + 9, block[5].toInt() and 0xFF).toByte()
        block[5] = permuteTable2At(r + 5, block[1].toInt() and 0xFF).toByte()
        block[1] = permuteTable2At(r + 1, tmp.toInt() and 0xFF).toByte()

        tmp = block[2]
        block[2] = permuteTable2At(r + 2, block[10].toInt() and 0xFF).toByte()
        block[10] = permuteTable2At(r + 10, tmp.toInt() and 0xFF).toByte()
        tmp = block[6]
        block[6] = permuteTable2At(r + 6, block[14].toInt() and 0xFF).toByte()
        block[14] = permuteTable2At(r + 14, tmp.toInt() and 0xFF).toByte()

        tmp = block[3]
        block[3] = permuteTable2At(r + 3, block[7].toInt() and 0xFF).toByte()
        block[7] = permuteTable2At(r + 7, block[11].toInt() and 0xFF).toByte()
        block[11] = permuteTable2At(r + 11, block[15].toInt() and 0xFF).toByte()
        block[15] = permuteTable2At(r + 15, tmp.toInt() and 0xFF).toByte()
    }

    private fun generateKeySchedule(keyMaterial: ByteArray, keySchedule: Array<IntArray>) {
        val buffer = ByteArray(16)
        var ti = 0
        tXor(keyMaterial, buffer)
        for (round in 0 until 11) {
            keySchedule[round][0] = readIntLE(buffer, 0)
            buffer[0] = (buffer[0].toInt() xor tableS1At(ti, buffer[0x0d].toInt() and 0xFF) xor (INDEX_MANGLE[round].toInt() and 0xFF)).toByte()
            buffer[1] = (buffer[1].toInt() xor tableS1At(ti + 1, buffer[0x0e].toInt() and 0xFF)).toByte()
            buffer[2] = (buffer[2].toInt() xor tableS1At(ti + 2, buffer[0x0f].toInt() and 0xFF)).toByte()
            buffer[3] = (buffer[3].toInt() xor tableS1At(ti + 3, buffer[0x0c].toInt() and 0xFF)).toByte()
            ti += 4

            keySchedule[round][1] = readIntLE(buffer, 4)
            writeIntLE(buffer, 4, readIntLE(buffer, 4) xor readIntLE(buffer, 0))
            keySchedule[round][2] = readIntLE(buffer, 8)
            writeIntLE(buffer, 8, readIntLE(buffer, 8) xor readIntLE(buffer, 4))
            keySchedule[round][3] = readIntLE(buffer, 12)
            writeIntLE(buffer, 12, readIntLE(buffer, 12) xor readIntLE(buffer, 8))
        }
    }

    private fun cycle(block: ByteArray, keySchedule: Array<IntArray>) {
        for (w in 0 until 4) {
            writeIntLE(block, w * 4, readIntLE(block, w * 4) xor keySchedule[10][w])
        }
        permuteBlock1(block)

        val key0 = ByteArray(4)
        val key1 = ByteArray(4)
        val key2 = ByteArray(4)
        val key3 = ByteArray(4)

        for (round in 0 until 9) {
            writeIntLE(key0, 0, keySchedule[9 - round][0])
            val ab0 = TABLE_S5[(block[3].toInt() xor key0[3].toInt()) and 0xFF] xor
                TABLE_S6[(block[2].toInt() xor key0[2].toInt()) and 0xFF] xor
                TABLE_S8[(block[0].toInt() xor key0[0].toInt()) and 0xFF] xor
                TABLE_S7[(block[1].toInt() xor key0[1].toInt()) and 0xFF]
            writeIntLE(block, 0, ab0)

            writeIntLE(key1, 0, keySchedule[9 - round][1])
            val ab1 = TABLE_S5[(block[7].toInt() xor key1[3].toInt()) and 0xFF] xor
                TABLE_S6[(block[6].toInt() xor key1[2].toInt()) and 0xFF] xor
                TABLE_S7[(block[5].toInt() xor key1[1].toInt()) and 0xFF] xor
                TABLE_S8[(block[4].toInt() xor key1[0].toInt()) and 0xFF]

            writeIntLE(key2, 0, keySchedule[9 - round][2])
            writeIntLE(key3, 0, keySchedule[9 - round][3])
            writeIntLE(block, 4, ab1)
            writeIntLE(
                block, 8,
                TABLE_S5[(block[11].toInt() xor key2[3].toInt()) and 0xFF] xor
                    TABLE_S6[(block[10].toInt() xor key2[2].toInt()) and 0xFF] xor
                    TABLE_S7[(block[9].toInt() xor key2[1].toInt()) and 0xFF] xor
                    TABLE_S8[(block[8].toInt() xor key2[0].toInt()) and 0xFF]
            )
            writeIntLE(
                block, 12,
                TABLE_S5[(block[15].toInt() xor key3[3].toInt()) and 0xFF] xor
                    TABLE_S6[(block[14].toInt() xor key3[2].toInt()) and 0xFF] xor
                    TABLE_S7[(block[13].toInt() xor key3[1].toInt()) and 0xFF] xor
                    TABLE_S8[(block[12].toInt() xor key3[0].toInt()) and 0xFF]
            )
            permuteBlock2(block, 8 - round)
        }

        for (w in 0 until 4) {
            writeIntLE(block, w * 4, readIntLE(block, w * 4) xor keySchedule[0][w])
        }
    }

    private fun decryptMessage(messageIn: ByteArray, decryptedMessage: ByteArray) {
        val buffer = ByteArray(16)
        val mode = messageIn[12].toInt() and 0xFF
        val modeKey = MESSAGE_KEY[mode]
        val modeIv = MESSAGE_IV[mode]

        for (i in 0 until 8) {
            val srcOff = if (mode == 3) 0x80 - 0x10 * i else 0x10 * (i + 1)
            System.arraycopy(messageIn, srcOff, buffer, 0, 16)

            for (j in 0 until 9) {
                val base = 0x80 - 0x10 * j
                buffer[0x0] = (messageTableAt(base + 0x0, buffer[0x0].toInt() and 0xFF) xor (modeKey[base + 0x0].toInt() and 0xFF)).toByte()
                buffer[0x4] = (messageTableAt(base + 0x4, buffer[0x4].toInt() and 0xFF) xor (modeKey[base + 0x4].toInt() and 0xFF)).toByte()
                buffer[0x8] = (messageTableAt(base + 0x8, buffer[0x8].toInt() and 0xFF) xor (modeKey[base + 0x8].toInt() and 0xFF)).toByte()
                buffer[0xc] = (messageTableAt(base + 0xc, buffer[0xc].toInt() and 0xFF) xor (modeKey[base + 0xc].toInt() and 0xFF)).toByte()

                var tmp = buffer[0x0d]
                buffer[0xd] = (messageTableAt(base + 0xd, buffer[0x9].toInt() and 0xFF) xor (modeKey[base + 0xd].toInt() and 0xFF)).toByte()
                buffer[0x9] = (messageTableAt(base + 0x9, buffer[0x5].toInt() and 0xFF) xor (modeKey[base + 0x9].toInt() and 0xFF)).toByte()
                buffer[0x5] = (messageTableAt(base + 0x5, buffer[0x1].toInt() and 0xFF) xor (modeKey[base + 0x5].toInt() and 0xFF)).toByte()
                buffer[0x1] = (messageTableAt(base + 0x1, tmp.toInt() and 0xFF) xor (modeKey[base + 0x1].toInt() and 0xFF)).toByte()

                tmp = buffer[0x02]
                buffer[0x2] = (messageTableAt(base + 0x2, buffer[0xa].toInt() and 0xFF) xor (modeKey[base + 0x2].toInt() and 0xFF)).toByte()
                buffer[0xa] = (messageTableAt(base + 0xa, tmp.toInt() and 0xFF) xor (modeKey[base + 0xa].toInt() and 0xFF)).toByte()
                tmp = buffer[0x06]
                buffer[0x6] = (messageTableAt(base + 0x6, buffer[0xe].toInt() and 0xFF) xor (modeKey[base + 0x6].toInt() and 0xFF)).toByte()
                buffer[0xe] = (messageTableAt(base + 0xe, tmp.toInt() and 0xFF) xor (modeKey[base + 0xe].toInt() and 0xFF)).toByte()

                tmp = buffer[0x3]
                buffer[0x3] = (messageTableAt(base + 0x3, buffer[0x7].toInt() and 0xFF) xor (modeKey[base + 0x3].toInt() and 0xFF)).toByte()
                buffer[0x7] = (messageTableAt(base + 0x7, buffer[0xb].toInt() and 0xFF) xor (modeKey[base + 0x7].toInt() and 0xFF)).toByte()
                buffer[0xb] = (messageTableAt(base + 0xb, buffer[0xf].toInt() and 0xFF) xor (modeKey[base + 0xb].toInt() and 0xFF)).toByte()
                buffer[0xf] = (messageTableAt(base + 0xf, tmp.toInt() and 0xFF) xor (modeKey[base + 0xf].toInt() and 0xFF)).toByte()

                val w0 = TABLE_S9[0x000 + (buffer[0x0].toInt() and 0xFF)] xor
                    TABLE_S9[0x100 + (buffer[0x1].toInt() and 0xFF)] xor
                    TABLE_S9[0x200 + (buffer[0x2].toInt() and 0xFF)] xor
                    TABLE_S9[0x300 + (buffer[0x3].toInt() and 0xFF)]
                val w1 = TABLE_S9[0x000 + (buffer[0x4].toInt() and 0xFF)] xor
                    TABLE_S9[0x100 + (buffer[0x5].toInt() and 0xFF)] xor
                    TABLE_S9[0x200 + (buffer[0x6].toInt() and 0xFF)] xor
                    TABLE_S9[0x300 + (buffer[0x7].toInt() and 0xFF)]
                val w2 = TABLE_S9[0x000 + (buffer[0x8].toInt() and 0xFF)] xor
                    TABLE_S9[0x100 + (buffer[0x9].toInt() and 0xFF)] xor
                    TABLE_S9[0x200 + (buffer[0xa].toInt() and 0xFF)] xor
                    TABLE_S9[0x300 + (buffer[0xb].toInt() and 0xFF)]
                val w3 = TABLE_S9[0x000 + (buffer[0xc].toInt() and 0xFF)] xor
                    TABLE_S9[0x100 + (buffer[0xd].toInt() and 0xFF)] xor
                    TABLE_S9[0x200 + (buffer[0xe].toInt() and 0xFF)] xor
                    TABLE_S9[0x300 + (buffer[0xf].toInt() and 0xFF)]
                writeIntLE(buffer, 0, w0)
                writeIntLE(buffer, 4, w1)
                writeIntLE(buffer, 8, w2)
                writeIntLE(buffer, 12, w3)
            }

            buffer[0x0] = TABLE_S10[(0x0 shl 8) + (buffer[0x0].toInt() and 0xFF)]
            buffer[0x4] = TABLE_S10[(0x4 shl 8) + (buffer[0x4].toInt() and 0xFF)]
            buffer[0x8] = TABLE_S10[(0x8 shl 8) + (buffer[0x8].toInt() and 0xFF)]
            buffer[0xc] = TABLE_S10[(0xc shl 8) + (buffer[0xc].toInt() and 0xFF)]

            var tmp = buffer[0x0d]
            buffer[0xd] = TABLE_S10[(0xd shl 8) + (buffer[0x9].toInt() and 0xFF)]
            buffer[0x9] = TABLE_S10[(0x9 shl 8) + (buffer[0x5].toInt() and 0xFF)]
            buffer[0x5] = TABLE_S10[(0x5 shl 8) + (buffer[0x1].toInt() and 0xFF)]
            buffer[0x1] = TABLE_S10[(0x1 shl 8) + (tmp.toInt() and 0xFF)]

            tmp = buffer[0x02]
            buffer[0x2] = TABLE_S10[(0x2 shl 8) + (buffer[0xa].toInt() and 0xFF)]
            buffer[0xa] = TABLE_S10[(0xa shl 8) + (tmp.toInt() and 0xFF)]
            tmp = buffer[0x06]
            buffer[0x6] = TABLE_S10[(0x6 shl 8) + (buffer[0xe].toInt() and 0xFF)]
            buffer[0xe] = TABLE_S10[(0xe shl 8) + (tmp.toInt() and 0xFF)]

            tmp = buffer[0x3]
            buffer[0x3] = TABLE_S10[(0x3 shl 8) + (buffer[0x7].toInt() and 0xFF)]
            buffer[0x7] = TABLE_S10[(0x7 shl 8) + (buffer[0xb].toInt() and 0xFF)]
            buffer[0xb] = TABLE_S10[(0xb shl 8) + (buffer[0xf].toInt() and 0xFF)]
            buffer[0xf] = TABLE_S10[(0xf shl 8) + (tmp.toInt() and 0xFF)]

            if (mode == 2 || mode == 1 || mode == 0) {
                if (i > 0) {
                    xorBlocks(buffer, 0, messageIn, 0x10 * i, decryptedMessage, 0x10 * i)
                } else {
                    xorBlocks(buffer, 0, modeIv, 0, decryptedMessage, 0x10 * i)
                }
            } else {
                val outOff = 0x70 - 0x10 * i
                if (i < 7) {
                    xorBlocks(buffer, 0, messageIn, outOff, decryptedMessage, outOff)
                } else {
                    xorBlocks(buffer, 0, modeIv, 0, decryptedMessage, outOff)
                }
            }
        }
    }

    private fun generateSessionKey(oldSap: ByteArray, messageIn: ByteArray, sessionKey: ByteArray) {
        val decryptedMessage = ByteArray(128)
        val newSap = ByteArray(320)
        val md5 = ByteArray(16)

        decryptMessage(messageIn, decryptedMessage)
        System.arraycopy(STATIC_SOURCE_1, 0, newSap, 0x000, 0x11)
        System.arraycopy(decryptedMessage, 0, newSap, 0x011, 0x80)
        System.arraycopy(oldSap, 0x80, newSap, 0x091, 0x80)
        System.arraycopy(STATIC_SOURCE_2, 0, newSap, 0x111, 0x2f)
        System.arraycopy(INITIAL_SESSION_KEY, 0, sessionKey, 0, 16)

        for (round in 0 until 5) {
            val baseOff = round * 64
            modifiedMd5(newSap, baseOff, sessionKey, md5)
            sapHash(newSap, baseOff, sessionKey)
            for (i in 0 until 4) {
                val skWord = readIntLE(sessionKey, i * 4)
                val md5Word = readIntLE(md5, i * 4)
                writeIntLE(sessionKey, i * 4, skWord + md5Word)
            }
        }

        for (i in 0 until 16 step 4) {
            var tmp = sessionKey[i]
            sessionKey[i] = sessionKey[i + 3]
            sessionKey[i + 3] = tmp
            tmp = sessionKey[i + 1]
            sessionKey[i + 1] = sessionKey[i + 2]
            sessionKey[i + 2] = tmp
        }

        for (i in 0 until 16) {
            sessionKey[i] = (sessionKey[i].toInt() xor 121).toByte()
        }
    }

    // ── modified_md5.c ───────────────────────────────────────────────────────

    private fun modifiedMd5(originalBlockIn: ByteArray, blockOffset: Int, keyIn: ByteArray, keyOut: ByteArray) {
        val blockIn = originalBlockIn.copyOfRange(blockOffset, blockOffset + 64)
        var a = readIntLE(keyIn, 0)
        var b = readIntLE(keyIn, 4)
        var c = readIntLE(keyIn, 8)
        var d = readIntLE(keyIn, 12)

        for (i in 0 until 64) {
            val j = when {
                i < 16 -> i
                i < 32 -> (5 * i + 1) % 16
                i < 48 -> (3 * i + 5) % 16
                else -> (7 * i) % 16
            }
            val input = ((blockIn[4 * j].toInt() and 0xFF) shl 24) or
                ((blockIn[4 * j + 1].toInt() and 0xFF) shl 16) or
                ((blockIn[4 * j + 2].toInt() and 0xFF) shl 8) or
                (blockIn[4 * j + 3].toInt() and 0xFF)
            var z = a + input + MD5_K[i]
            val fgh = when {
                i < 16 -> (b and c) or (b.inv() and d)
                i < 32 -> (b and d) or (c and d.inv())
                i < 48 -> b xor c xor d
                else -> c xor (b or d.inv())
            }
            val s = MD5_SHIFT[i]
            z = rol32(z + fgh, s) + b
            val tmp = d
            d = c
            c = b
            b = z
            a = tmp

            if (i == 31) {
                swapWords(blockIn, a and 15, b and 15)
                swapWords(blockIn, c and 15, d and 15)
                swapWords(blockIn, (a ushr 4) and 15, (b ushr 4) and 15)
                swapWords(blockIn, (a ushr 8) and 15, (b ushr 8) and 15)
                swapWords(blockIn, (a ushr 12) and 15, (b ushr 12) and 15)
            }
        }

        writeIntLE(keyOut, 0, readIntLE(keyIn, 0) + a)
        writeIntLE(keyOut, 4, readIntLE(keyIn, 4) + b)
        writeIntLE(keyOut, 8, readIntLE(keyIn, 8) + c)
        writeIntLE(keyOut, 12, readIntLE(keyIn, 12) + d)
    }

    private fun swapWords(buf: ByteArray, w1: Int, w2: Int) {
        val o1 = w1 * 4
        val o2 = w2 * 4
        for (i in 0 until 4) {
            val t = buf[o1 + i]
            buf[o1 + i] = buf[o2 + i]
            buf[o2 + i] = t
        }
    }

    private fun rol32(input: Int, count: Int): Int =
        (input shl count) or (input ushr (32 - count))

    // ── sap_hash.c & hand_garble.c ───────────────────────────────────────────

    private fun rol8(input: Int, count: Int): Int {
        val v = input and 0xFF
        return ((v shl count) and 0xFF) or (v ushr (8 - count))
    }

    private fun rol8x(input: Int, count: Int): Int {
        val v = input and 0xFF
        return (v shl count) or (v ushr (8 - count))
    }

    private fun weirdRor8(input: Int, count: Int): Int {
        if (count == 0) return 0
        val v = input and 0xFF
        return ((v ushr count) and 0xFF) or (v shl (8 - count))
    }

    private fun weirdRol8(input: Int, count: Int): Int {
        if (count == 0) return 0
        val v = input and 0xFF
        return ((v shl count) and 0xFF) or (v ushr (8 - count))
    }

    private fun weirdRol32(input: Int, count: Int): Int {
        if (count == 0) return 0
        val v = input and 0xFF
        return (v shl count) xor (v ushr (8 - count))
    }

    private fun umod(v: Int, m: Int): Int = ((v.toLong() and 0xFFFFFFFFL) % m).toInt()

    private fun sapHash(blockIn: ByteArray, blockOffset: Int, keyOut: ByteArray) {
        val buffer0 = intArrayOf(0x96, 0x5F, 0xC6, 0x53, 0xF8, 0x46, 0xCC, 0x18, 0xDF, 0xBE, 0xB2, 0xF8, 0x38, 0xD7, 0xEC, 0x22, 0x03, 0xD1, 0x20, 0x8F)
        val buffer1 = IntArray(210)
        val buffer2 = intArrayOf(0x43, 0x54, 0x62, 0x7A, 0x18, 0xC3, 0xD6, 0xB3, 0x9A, 0x56, 0xF6, 0x1C, 0x14, 0x3F, 0x0C, 0x1D, 0x3B, 0x36, 0x83, 0xB1, 0x39, 0x51, 0x4A, 0xAA, 0x09, 0x3E, 0xFE, 0x44, 0xAF, 0xDE, 0xC3, 0x20, 0x9D, 0x42, 0x3A)
        val buffer3 = IntArray(132)
        val buffer4 = intArrayOf(0xED, 0x25, 0xD1, 0xBB, 0xBC, 0x27, 0x9F, 0x02, 0xA2, 0xA9, 0x11, 0x00, 0x0C, 0xB3, 0x52, 0xC0, 0xBD, 0xE3, 0x1B, 0x49, 0xC7)
        val i0Index = intArrayOf(18, 22, 23, 0, 5, 19, 32, 31, 10, 21, 30)

        for (i in 0 until 210) {
            val inWord = readIntLE(blockIn, blockOffset + ((i % 64) ushr 2) * 4)
            buffer1[i] = (inWord ushr ((3 - (i % 4)) shl 3)) and 0xFF
        }

        for (i in 0 until 840) {
            val x = buffer1[umod(i - 155, 210)]
            val y = buffer1[umod(i - 57, 210)]
            val z = buffer1[umod(i - 13, 210)]
            val w = buffer1[i % 210]
            buffer1[i % 210] = (rol8(y, 5) + (rol8(z, 3) xor w) - rol8(x, 7)) and 0xFF
        }

        garble(buffer0, buffer1, buffer2, buffer3, buffer4)

        val out = IntArray(16) { 0xE1 }
        for (i in 0 until 11) {
            out[i] = if (i == 3) 0x3d else ((out[i] + buffer3[i0Index[i] * 4]) and 0xFF)
        }
        for (i in 0 until 20) out[i % 16] = out[i % 16] xor buffer0[i]
        for (i in 0 until 35) out[i % 16] = out[i % 16] xor buffer2[i]
        for (i in 0 until 210) out[i % 16] = out[i % 16] xor buffer1[i]

        for (j in 0 until 16) {
            for (i in 0 until 16) {
                val x = out[umod(i - 7, 16)]
                val y = out[i % 16]
                val z = out[umod(i - 37, 16)]
                val w = out[umod(i - 177, 16)]
                out[i] = (rol8(x, 1) xor y xor rol8(z, 6) xor rol8(w, 5)) and 0xFF
            }
        }
        for (i in 0 until 16) keyOut[i] = out[i].toByte()
    }

    private fun garble(
        buffer0: IntArray,
        buffer1: IntArray,
        buffer2: IntArray,
        buffer3: IntArray,
        buffer4: IntArray
    ) {
        var tmp: Int
        var tmp2: Int
        var tmp3: Int
        var A: Int
        var B: Int
        var C: Int
        var D: Int
        var E: Int
        var M: Int
        var J: Int
        var G: Int
        var F: Int
        var H: Int
        var K: Int
        var R: Int
        var S: Int
        var T: Int
        var U: Int
        var V: Int
        var W: Int
        var X: Int
        var Y: Int
        var Z: Int

        buffer2[12] = (0x14 + (((buffer1[64] and 92) or ((buffer1[99] / 3) and 35)) and buffer4[umod(rol8x(buffer4[buffer1[206] % 21], 4), 21)])) and 0xFF
        buffer1[4] = ((buffer1[99] / 5) * (buffer1[99] / 5) * 2) and 0xFF
        buffer2[34] = 0xb8
        buffer1[153] = (buffer1[153] xor (buffer2[buffer1[203] % 35] * buffer2[buffer1[203] % 35] * buffer1[190])) and 0xFF
        buffer0[3] = (buffer0[3] - (((buffer4[buffer1[205] % 21] ushr 1) and 80) or 0xe6440)) and 0xFF
        buffer0[16] = 0x93
        buffer0[13] = 0x62
        buffer1[33] = (buffer1[33] - (buffer4[buffer1[36] % 21] and 0xf6)) and 0xFF

        tmp2 = buffer2[buffer1[67] % 35]
        buffer2[12] = 0x07

        tmp = buffer0[buffer1[181] % 20]
        buffer1[2] = (buffer1[2] - 3136) and 0xFF

        buffer0[19] = buffer4[buffer1[58] % 21]
        buffer3[0] = (92 - buffer2[buffer1[32] % 35]) and 0xFF
        buffer3[4] = (buffer2[buffer1[15] % 35] + 0x9e) and 0xFF
        buffer1[34] = (buffer1[34] + (buffer4[((buffer2[buffer1[15] % 35] + 0x9e) and 0xFF) % 21] / 5)) and 0xFF
        buffer0[19] = (buffer0[19] + 0xfffffee6.toInt() - ((buffer0[buffer3[4] % 20] ushr 1) and 102)) and 0xFF

        buffer1[15] = ((3 * (((buffer1[72] ushr (buffer4[buffer1[190] % 21] and 7)) xor (buffer1[72] shl ((7 - (buffer4[buffer1[190] % 21] - 1)) and 7))) - (3 * buffer4[buffer1[126] % 21]))) xor buffer1[15]) and 0xFF
        buffer0[15] = (buffer0[15] xor (buffer2[buffer1[181] % 35] * buffer2[buffer1[181] % 35] * buffer2[buffer1[181] % 35])) and 0xFF
        buffer2[4] = (buffer2[4] xor (buffer1[202] / 3)) and 0xFF

        A = 92 - buffer0[buffer3[0] % 20]
        E = (A and 0xc6) or (buffer1[105].inv() and 0xc6) or (A and buffer1[105].inv())
        buffer2[1] = (buffer2[1] + (E * E * E)) and 0xFF

        buffer0[19] = (buffer0[19] xor (((224 or (buffer4[buffer1[92] % 21] and 27)) * buffer2[buffer1[41] % 35]) / 3)) and 0xFF
        buffer1[140] = (buffer1[140] + weirdRor8(92, buffer1[5] and 7)) and 0xFF
        buffer2[12] = (buffer2[12] + (((((buffer1[4].inv() xor buffer2[buffer1[12] % 35]) or buffer1[182]) and 192) or ((buffer1[4].inv() xor buffer2[buffer1[12] % 35]) and buffer1[182])))) and 0xFF
        buffer1[36] = (buffer1[36] + 125) and 0xFF
        buffer1[124] = rol8x((((74 and buffer1[138]) or ((74 or buffer1[138]) and buffer0[15])) and buffer0[buffer1[43] % 20]) or (((74 and buffer1[138]) or ((74 or buffer1[138]) and buffer0[15]) or buffer0[buffer1[43] % 20]) and 95), 4) and 0xFF
        buffer3[8] = ((((buffer0[buffer3[4] % 20] and 95) and ((buffer4[buffer1[68] % 21] and 46) shl 1)) or 16) xor 92) and 0xFF

        A = buffer1[177] + buffer4[buffer1[79] % 21]
        D = (((A ushr 1) or ((3 * buffer1[148]) / 5)) and buffer2[1]) or ((A ushr 1) and ((3 * buffer1[148]) / 5))
        buffer3[12] = (-34 - D) and 0xFF

        A = 8 - (buffer2[22] and 7)
        B = buffer1[33] ushr (A and 7)
        C = buffer1[33] shl (buffer2[22] and 7)
        buffer2[16] = (buffer2[16] + ((buffer2[buffer3[0] % 35] and 159) or buffer0[buffer3[4] % 20] or 8) - ((B xor C) or 128)) and 0xFF

        buffer0[14] = (buffer0[14] xor buffer2[buffer3[12] % 35]) and 0xFF

        A = weirdRol8(buffer4[buffer0[buffer1[201] % 20] % 21], (buffer2[buffer1[112] % 35] shl 1) and 7)
        D = (buffer0[buffer1[208] % 20] and 131) or (buffer0[buffer1[164] % 20] and 124)
        buffer1[19] = (buffer1[19] + ((A and (D / 5)) or ((A or (D / 5)) and 37))) and 0xFF

        buffer2[8] = weirdRor8(140, ((buffer4[buffer1[45] % 21] + 92) * (buffer4[buffer1[45] % 21] + 92)) and 7) and 0xFF
        buffer1[190] = 56
        buffer2[8] = (buffer2[8] xor buffer3[0]) and 0xFF
        buffer1[53] = ((buffer0[buffer1[83] % 20] or 204) / 5).inv() and 0xFF
        buffer0[13] = (buffer0[13] + buffer0[buffer1[41] % 20]) and 0xFF
        buffer0[10] = (((buffer2[buffer3[0] % 35] and buffer1[2]) or ((buffer2[buffer3[0] % 35] or buffer1[2]) and buffer3[12])) / 15) and 0xFF

        A = (((56 or (buffer4[buffer1[2] % 21] and 68)) or buffer2[buffer3[8] % 35]) and 42) or (((buffer4[buffer1[2] % 21] and 68) or 56) and buffer2[buffer3[8] % 35])
        buffer3[16] = ((A * A) + 110) and 0xFF
        buffer3[20] = (202 - buffer3[16]) and 0xFF
        buffer3[24] = buffer1[151]
        buffer2[13] = (buffer2[13] xor buffer4[buffer3[0] % 21]) and 0xFF

        B = ((buffer2[buffer1[179] % 35] - 38) and 177) or (buffer3[12] and 177)
        C = (buffer2[buffer1[179] % 35] - 38) and buffer3[12]
        buffer3[28] = (30 + ((B or C) * (B or C))) and 0xFF
        buffer3[32] = (buffer3[28] + 62) and 0xFF

        A = ((buffer3[20] + (buffer3[0] and 74)) or buffer4[buffer3[0] % 21].inv()) and 121
        B = (buffer3[20] + (buffer3[0] and 74)) and buffer4[buffer3[0] % 21].inv()
        tmp3 = A or B
        C = (((tmp3 xor 0xffffffa6.toInt()) or buffer3[0]) and 4) or ((tmp3 xor 0xffffffa6.toInt()) and buffer3[0])
        buffer1[47] = ((buffer2[buffer1[89] % 35] + C) xor buffer1[47]) and 0xFF
        buffer3[36] = (((rol8((tmp and 179) + 68, 2) and buffer0[3]) or (tmp2 and buffer0[3].inv())) - 15) and 0xFF
        buffer1[123] = (buffer1[123] xor 221) and 0xFF

        A = (buffer4[buffer3[0] % 21] / 3) - buffer2[buffer3[4] % 35]
        C = (((buffer3[0] and 163) + 92) and 246) or (buffer3[0] and 92)
        E = ((C or buffer3[24]) and 54) or (C and buffer3[24])
        buffer3[40] = (A - E) and 0xFF
        buffer3[44] = (tmp3 xor 81 xor (((buffer3[0] ushr 1) and 101) + 26)) and 0xFF
        buffer3[48] = (buffer2[buffer3[4] % 35] and 27) and 0xFF
        buffer3[52] = 27
        buffer3[56] = 199

        buffer3[64] = (buffer3[4] + (((((((buffer3[40] or buffer3[24]) and 177) or (buffer3[40] and buffer3[24])) and (((buffer4[buffer3[0] % 20] and 177) or 176) or (buffer4[buffer3[0] % 21] and 3.inv()))) or ((((buffer3[40] and buffer3[24]) or ((buffer3[40] or buffer3[24]) and 177)) and 199) or ((((buffer4[buffer3[0] % 21] and 1) + 176) or (buffer4[buffer3[0] % 21] and 3.inv())) and buffer3[56]))) and buffer3[52].inv()) or buffer3[48])) and 0xFF

        buffer2[33] = (buffer2[33] xor buffer1[26]) and 0xFF
        buffer1[106] = (buffer1[106] xor buffer3[20] xor 133) and 0xFF
        buffer2[30] = (((buffer3[64] / 3) - (275 or (buffer3[0] and 247))) xor buffer0[buffer1[122] % 20]) and 0xFF
        buffer1[22] = ((buffer2[buffer1[90] % 35] and 95) or 68) and 0xFF

        A = (buffer4[buffer3[36] % 21] and 184) or (buffer2[buffer3[44] % 35] and 184.inv())
        buffer2[18] = (buffer2[18] + ((A * A * A) ushr 1)) and 0xFF
        buffer2[5] = (buffer2[5] - buffer4[buffer1[92] % 21]) and 0xFF

        A = (((buffer1[41] and 24.inv()) or (buffer2[buffer1[183] % 35] and 24)) and (buffer3[16] + 53)) or (buffer3[20] and buffer2[buffer3[20] % 35])
        B = (buffer1[17] and buffer3[44].inv()) or (buffer0[buffer1[59] % 20] and buffer3[44])
        buffer2[18] = (buffer2[18] xor (A * B)) and 0xFF

        A = weirdRor8(buffer1[11], buffer2[buffer1[28] % 35] and 7) and 7
        B = (((buffer0[buffer1[93] % 20] and buffer0[14].inv()) or (buffer0[14] and 150)) and 28.inv()) or (buffer1[7] and 28)
        buffer2[22] = (((((B or weirdRol8(buffer2[buffer3[0] % 35], A)) and buffer2[33]) or (B and weirdRol8(buffer2[buffer3[0] % 35], A))) + 74) and 0xFF)

        A = buffer4[(buffer0[buffer1[39] % 20] xor 217) % 21]
        buffer0[15] = (buffer0[15] - (((((buffer3[20] or buffer3[0]) and 214) or (buffer3[20] and buffer3[0])) and A) or ((((buffer3[20] or buffer3[0]) and 214) or (buffer3[20] and buffer3[0]) or A) and buffer3[32]))) and 0xFF

        B = (((buffer2[buffer1[57] % 35] and buffer0[buffer3[64] % 20]) or ((buffer0[buffer3[64] % 20] or buffer2[buffer1[57] % 35]) and 95) or (buffer3[64] and 45) or 82) and 32)
        C = ((buffer2[buffer1[57] % 35] and buffer0[buffer3[64] % 20]) or ((buffer2[buffer1[57] % 35] or buffer0[buffer3[64] % 20]) and 95)) and ((buffer3[64] and 45) or 82)
        D = (((buffer3[0] / 3) - (buffer3[64] or buffer1[22])) xor (buffer3[28] + 62) xor (B or C))
        T = buffer0[(D and 0xFF) % 20]

        buffer3[68] = ((buffer0[buffer1[99] % 20] * buffer0[buffer1[99] % 20] * buffer0[buffer1[99] % 20] * buffer0[buffer1[99] % 20]) or buffer2[buffer3[64] % 35]) and 0xFF

        U = buffer0[buffer1[50] % 20]
        W = buffer2[buffer1[138] % 35]
        X = buffer4[buffer1[39] % 21]
        Y = buffer0[buffer1[4] % 20]
        Z = buffer4[buffer1[202] % 21]
        V = buffer0[buffer1[151] % 20]
        S = buffer2[buffer1[14] % 35]
        R = buffer0[buffer1[145] % 20]

        A = (buffer2[buffer3[68] % 35] and buffer0[buffer1[209] % 20]) or ((buffer2[buffer3[68] % 35] or buffer0[buffer1[209] % 20]) and 24)
        B = weirdRol8(buffer4[buffer1[127] % 21], buffer2[buffer3[68] % 35] and 7)
        C = (A and buffer0[10]) or (B and buffer0[10].inv())
        D = 7 xor (buffer4[buffer2[buffer3[36] % 35] % 21] shl 1)
        buffer3[72] = ((C and 71) or (D and 71.inv())) and 0xFF

        buffer2[2] = (buffer2[2] + ((((buffer0[buffer3[20] % 20] shl 1) and 159) or (buffer4[buffer1[190] % 21] and 159.inv())) and ((((buffer4[buffer3[64] % 21] and 110) or (buffer0[buffer1[25] % 20] and 110.inv())) and 150.inv()) or (buffer1[25] and 150)))) and 0xFF
        buffer2[14] = (buffer2[14] - (((buffer2[buffer3[20] % 35] and (buffer3[72] xor buffer2[buffer1[100] % 35])) and 34.inv()) or (buffer1[97] and 34))) and 0xFF
        buffer0[17] = 115
        buffer1[23] = (buffer1[23] xor ((((((buffer4[buffer1[17] % 21] or buffer0[buffer3[20] % 20]) and buffer3[72]) or (buffer4[buffer1[17] % 21] and buffer0[buffer3[20] % 20])) and (buffer1[50] / 3)) or ((((buffer4[buffer1[17] % 21] or buffer0[buffer3[20] % 20]) and buffer3[72]) or (buffer4[buffer1[17] % 21] and buffer0[buffer3[20] % 20]) or (buffer1[50] / 3)) and 246)) shl 1)) and 0xFF
        buffer0[13] = ((((((buffer0[buffer3[40] % 20] or buffer1[10]) and 82) or (buffer0[buffer3[40] % 20] and buffer1[10])) and 209) or ((buffer0[buffer1[39] % 20] shl 1) and 46)) ushr 1) and 0xFF
        buffer2[33] = (buffer2[33] - (buffer1[113] and 9)) and 0xFF
        buffer2[28] = (buffer2[28] - ((((2 or (buffer1[110] and 222)) ushr 1) and 223.inv()) or (buffer3[20] and 223))) and 0xFF

        J = weirdRol8(V or Z, U and 7)
        A = (buffer2[16] and T) or (W and buffer2[16].inv())
        B = (buffer1[33] and 17) or (X and 17.inv())
        E = ((Y or ((A + B) / 5)) and 147) or (Y and ((A + B) / 5))
        M = (buffer3[40] and buffer4[((buffer3[8] + J + E) and 0xFF) % 21]) or ((buffer3[40] or buffer4[((buffer3[8] + J + E) and 0xFF) % 21]) and buffer2[23])

        buffer0[15] = ((((buffer4[buffer3[20] % 21] - 48) and buffer1[184].inv()) or ((buffer4[buffer3[20] % 21] - 48) and 189) or (189 and buffer1[184].inv())) and (M * M * M)) and 0xFF
        buffer2[22] = (buffer2[22] + buffer1[183]) and 0xFF
        buffer3[76] = ((3 * buffer4[buffer1[1] % 21]) xor buffer3[0]) and 0xFF

        A = buffer2[((buffer3[8] + (J + E)) and 0xFF) % 35]
        F = (((buffer4[buffer1[178] % 21] and A) or ((buffer4[buffer1[178] % 21] or A) and 209)) * buffer0[buffer1[13] % 20]) * (buffer4[buffer1[26] % 21] ushr 1)
        G = (F + 0x733ffff9) * 198 - (((F + 0x733ffff9) * 396 + 212) and 212) + 85
        buffer3[80] = (buffer3[36] + (G xor 148) + ((G xor 107) shl 1) - 127) and 0xFF

        buffer3[84] = ((buffer2[buffer3[64] % 35] and 245) or (buffer2[buffer3[20] % 35] and 10)) and 0xFF
        A = buffer0[buffer3[68] % 20] or 81
        buffer2[18] = (buffer2[18] - (((A * A * A) and buffer0[15].inv()) or ((buffer3[80] / 15) and buffer0[15]))) and 0xFF
        buffer3[88] = (buffer3[8] + J + E - buffer0[buffer1[160] % 20] + (buffer4[buffer0[((buffer3[8] + J + E) and 255) % 20] % 21] / 3)) and 0xFF

        B = ((R xor buffer3[72]) and 198.inv()) or ((S * S) and 198)
        F = (buffer4[buffer1[69] % 21] and buffer1[172]) or ((buffer4[buffer1[69] % 21] or buffer1[172]) and ((buffer3[12] - B) + 77))
        buffer0[16] = (147 - ((buffer3[72] and ((F and 251) or 1)) or (((F and 250) or buffer3[72]) and 198))) and 0xFF

        C = (buffer4[buffer1[168] % 21] and buffer0[buffer1[29] % 20] and 7) or ((buffer4[buffer1[168] % 21] or buffer0[buffer1[29] % 20]) and 6)
        F = (buffer4[buffer1[155] % 21] and buffer1[105]) or ((buffer4[buffer1[155] % 21] or buffer1[105]) and 141)
        buffer0[3] = (buffer0[3] - buffer4[umod(weirdRol32(F, C), 21)]) and 0xFF

        val invB2 = ((buffer2[buffer3[84] % 35].inv().toLong() and 0xFFFFFFFFL) / 5L).toInt()
        buffer1[5] = (weirdRor8(buffer0[12], (buffer0[buffer1[61] % 20] / 5) and 7) xor invB2) and 0xFF
        buffer1[198] = (buffer1[198] + buffer1[3]) and 0xFF
        A = 162 or buffer2[buffer3[64] % 35]
        buffer1[164] = (buffer1[164] + ((A * A) / 5)) and 0xFF

        G = weirdRor8(139, buffer3[80] and 7)
        C = ((buffer4[buffer3[64] % 21] * buffer4[buffer3[64] % 21] * buffer4[buffer3[64] % 21]) and 95) or (buffer0[buffer3[40] % 20] and 95.inv())
        buffer3[92] = ((G and 12) or (buffer0[buffer3[20] % 20] and 12) or (G and buffer0[buffer3[20] % 20]) or C) and 0xFF

        buffer2[12] = (buffer2[12] + (((buffer1[103] and 32) or (buffer3[92] and (buffer1[103] or 60)) or 16) / 3)) and 0xFF
        buffer3[96] = buffer1[143]
        buffer3[100] = 27
        buffer3[104] = ((((buffer3[40] and buffer2[8].inv()) or (buffer1[35] and buffer2[8])) and buffer3[64]) xor 119) and 0xFF
        buffer3[108] = (238 and ((((buffer3[40] and buffer2[8].inv()) or (buffer1[35] and buffer2[8])) and buffer3[64]) shl 1)) and 0xFF
        buffer3[112] = ((buffer3[64].inv() and (buffer3[84] / 3)) xor 49) and 0xFF
        buffer3[116] = (98 and ((buffer3[64].inv() and (buffer3[84] / 3)) shl 1)) and 0xFF

        A = (buffer1[35] and buffer2[8]) or (buffer3[40] and buffer2[8].inv())
        B = (A and buffer3[64]) or ((buffer3[84] / 3) and buffer3[64].inv())
        buffer1[143] = (buffer3[96] - ((B and (86 + ((buffer1[172] and 64) ushr 1))) or (((((buffer1[172] and 65) ushr 1) xor 86) or ((buffer3[64].inv() and (buffer3[84] / 3)) or (((buffer3[40] and buffer2[8].inv()) or (buffer1[35] and buffer2[8])) and buffer3[64]))) and buffer3[100]))) and 0xFF

        buffer2[29] = 162
        A = (((buffer4[buffer3[88] % 21] and 160) or (buffer0[buffer1[125] % 20] and 95)) ushr 1)
        B = buffer2[buffer1[149] % 35] xor (buffer1[43] * buffer1[43])
        buffer0[15] = (buffer0[15] + ((B and A) or ((A or B) and 115))) and 0xFF
        buffer3[120] = (buffer3[64] - buffer0[buffer3[40] % 20]) and 0xFF
        buffer1[95] = buffer4[buffer3[20] % 21]

        A = weirdRor8(buffer2[buffer3[80] % 35], (buffer2[buffer1[17] % 35] * buffer2[buffer1[17] % 35] * buffer2[buffer1[17] % 35]) and 7)
        buffer0[7] = (buffer0[7] - (A * A)) and 0xFF
        buffer2[8] = (buffer2[8] - buffer1[184] + (buffer4[buffer1[202] % 21] * buffer4[buffer1[202] % 21] * buffer4[buffer1[202] % 21])) and 0xFF
        buffer0[16] = ((buffer2[buffer1[102] % 35] shl 1) and 132) and 0xFF
        buffer3[124] = ((buffer4[buffer3[40] % 21] ushr 1) xor buffer3[68]) and 0xFF
        buffer0[7] = (buffer0[7] - (buffer0[buffer1[191] % 20] - (((buffer4[buffer1[80] % 21] shl 1) and 177.inv()) or (buffer4[buffer4[buffer3[88] % 21] % 21] and 177)))) and 0xFF
        buffer0[6] = buffer0[buffer1[119] % 20]

        A = (buffer4[buffer1[190] % 21] and 209.inv()) or (buffer1[118] and 209)
        B = buffer0[buffer3[120] % 20] * buffer0[buffer3[120] % 20]
        buffer0[12] = ((buffer0[buffer3[84] % 20] xor (buffer2[buffer1[71] % 35] + buffer2[buffer1[15] % 35])) and ((A and B) or ((A or B) and 27))) and 0xFF

        B = (buffer1[32] and buffer2[buffer3[88] % 35]) or ((buffer1[32] or buffer2[buffer3[88] % 35]) and 23)
        D = ((buffer4[buffer1[57] % 21] * 231) and 169) or (B and 86)
        F = (((buffer0[buffer1[82] % 20] and 29.inv()) or (buffer4[buffer3[124] % 21] and 29)) and 190) or (buffer4[umod(D / 5, 21)] and 190.inv())
        H = buffer0[buffer3[40] % 20] * buffer0[buffer3[40] % 20] * buffer0[buffer3[40] % 20]
        K = (H and buffer1[82]) or (H and 92) or (buffer1[82] and 92)
        buffer3[128] = (((F and K) or ((F or K) and 192)) xor (D / 5)) and 0xFF

        buffer2[25] = (buffer2[25] xor (((buffer0[buffer3[120] % 20] shl 1) * buffer1[5]) - (weirdRol8(buffer3[76], buffer4[buffer3[124] % 21] and 7) and (buffer3[20] + 110)))) and 0xFF
    }

    private fun readIntLE(b: ByteArray, off: Int): Int =
        (b[off].toInt() and 0xFF) or
            ((b[off + 1].toInt() and 0xFF) shl 8) or
            ((b[off + 2].toInt() and 0xFF) shl 16) or
            ((b[off + 3].toInt() and 0xFF) shl 24)

    private fun writeIntLE(b: ByteArray, off: Int, v: Int) {
        b[off] = (v and 0xFF).toByte()
        b[off + 1] = ((v ushr 8) and 0xFF).toByte()
        b[off + 2] = ((v ushr 16) and 0xFF).toByte()
        b[off + 3] = ((v ushr 24) and 0xFF).toByte()
    }

    companion object {
        private val FP_HEADER = byteArrayOf(
            0x46, 0x50, 0x4c, 0x59, 0x03, 0x01, 0x04, 0x00, 0x00, 0x00, 0x00, 0x14
        )

        private val REPLY_MESSAGES: Array<ByteArray> = arrayOf(
            byteArrayOf(0x46,0x50,0x4c,0x59,0x03,0x01,0x02,0x00,0x00,0x00,0x00,0x82.toByte(),0x02,0x00,0x0f,0x9f.toByte(),0x3f,0x9e.toByte(),0x0a,0x25,0x21,0xdb.toByte(),0xdf.toByte(),0x31,0x2a,0xb2.toByte(),0xbf.toByte(),0xb2.toByte(),0x9e.toByte(),0x8d.toByte(),0x23,0x2b,0x63,0x76,0xa8.toByte(),0xc8.toByte(),0x18,0x70,0x1d,0x22,0xae.toByte(),0x93.toByte(),0xd8.toByte(),0x27,0x37,0xfe.toByte(),0xaf.toByte(),0x9d.toByte(),0xb4.toByte(),0xfd.toByte(),0xf4.toByte(),0x1c,0x2d,0xba.toByte(),0x9d.toByte(),0x1f,0x49,0xca.toByte(),0xaa.toByte(),0xbf.toByte(),0x65,0x91.toByte(),0xac.toByte(),0x1f,0x7b,0xc6.toByte(),0xf7.toByte(),0xe0.toByte(),0x66,0x3d,0x21,0xaf.toByte(),0xe0.toByte(),0x15,0x65,0x95.toByte(),0x3e,0xab.toByte(),0x81.toByte(),0xf4.toByte(),0x18,0xce.toByte(),0xed.toByte(),0x09,0x5a,0xdb.toByte(),0x7c,0x3d,0x0e,0x25,0x49,0x09,0xa7.toByte(),0x98.toByte(),0x31,0xd4.toByte(),0x9c.toByte(),0x39,0x82.toByte(),0x97.toByte(),0x34,0x34,0xfa.toByte(),0xcb.toByte(),0x42,0xc6.toByte(),0x3a,0x1c,0xd9.toByte(),0x11,0xa6.toByte(),0xfe.toByte(),0x94.toByte(),0x1a,0x8a.toByte(),0x6d,0x4a,0x74,0x3b,0x46,0xc3.toByte(),0xa7.toByte(),0x64,0x9e.toByte(),0x44,0xc7.toByte(),0x89.toByte(),0x55,0xe4.toByte(),0x9d.toByte(),0x81.toByte(),0x55,0x00,0x95.toByte(),0x49,0xc4.toByte(),0xe2.toByte(),0xf7.toByte(),0xa3.toByte(),0xf6.toByte(),0xd5.toByte(),0xba.toByte()),
            byteArrayOf(0x46,0x50,0x4c,0x59,0x03,0x01,0x02,0x00,0x00,0x00,0x00,0x82.toByte(),0x02,0x01,0xcf.toByte(),0x32,0xa2.toByte(),0x57,0x14,0xb2.toByte(),0x52,0x4f,0x8a.toByte(),0xa0.toByte(),0xad.toByte(),0x7a,0xf1.toByte(),0x64,0xe3.toByte(),0x7b,0xcf.toByte(),0x44,0x24,0xe2.toByte(),0x00,0x04,0x7e,0xfc.toByte(),0x0a,0xd6.toByte(),0x7a,0xfc.toByte(),0xd9.toByte(),0x5d,0xed.toByte(),0x1c,0x27,0x30,0xbb.toByte(),0x59,0x1b,0x96.toByte(),0x2e,0xd6.toByte(),0x3a,0x9c.toByte(),0x4d,0xed.toByte(),0x88.toByte(),0xba.toByte(),0x8f.toByte(),0xc7.toByte(),0x8d.toByte(),0xe6.toByte(),0x4d,0x91.toByte(),0xcc.toByte(),0xfd.toByte(),0x5c,0x7b,0x56,0xda.toByte(),0x88.toByte(),0xe3.toByte(),0x1f,0x5c,0xce.toByte(),0xaf.toByte(),0xc7.toByte(),0x43,0x19,0x95.toByte(),0xa0.toByte(),0x16,0x65,0xa5.toByte(),0x4e,0x19,0x39,0xd2.toByte(),0x5b,0x94.toByte(),0xdb.toByte(),0x64,0xb9.toByte(),0xe4.toByte(),0x5d,0x8d.toByte(),0x06,0x3e,0x1e,0x6a,0xf0.toByte(),0x7e,0x96.toByte(),0x56,0x16,0x2b,0x0e,0xfa.toByte(),0x40,0x42,0x75,0xea.toByte(),0x5a,0x44,0xd9.toByte(),0x59,0x1c,0x72,0x56,0xb9.toByte(),0xfb.toByte(),0xe6.toByte(),0x51,0x38,0x98.toByte(),0xb8.toByte(),0x02,0x27,0x72,0x19,0x88.toByte(),0x57,0x16,0x50,0x94.toByte(),0x2a,0xd9.toByte(),0x46,0x68,0x8a.toByte()),
            byteArrayOf(0x46,0x50,0x4c,0x59,0x03,0x01,0x02,0x00,0x00,0x00,0x00,0x82.toByte(),0x02,0x02,0xc1.toByte(),0x69,0xa3.toByte(),0x52,0xee.toByte(),0xed.toByte(),0x35,0xb1.toByte(),0x8c.toByte(),0xdd.toByte(),0x9c.toByte(),0x58,0xd6.toByte(),0x4f,0x16,0xc1.toByte(),0x51,0x9a.toByte(),0x89.toByte(),0xeb.toByte(),0x53,0x17,0xbd.toByte(),0x0d,0x43,0x36,0xcd.toByte(),0x68,0xf6.toByte(),0x38,0xff.toByte(),0x9d.toByte(),0x01,0x6a,0x5b,0x52,0xb7.toByte(),0xfa.toByte(),0x92.toByte(),0x16,0xb2.toByte(),0xb6.toByte(),0x54,0x82.toByte(),0xc7.toByte(),0x84.toByte(),0x44,0x11,0x81.toByte(),0x21,0xa2.toByte(),0xc7.toByte(),0xfe.toByte(),0xd8.toByte(),0x3d,0xb7.toByte(),0x11,0x9e.toByte(),0x91.toByte(),0x82.toByte(),0xaa.toByte(),0xd7.toByte(),0xd1.toByte(),0x8c.toByte(),0x70,0x63,0xe2.toByte(),0xa4.toByte(),0x57,0x55,0x59,0x10,0xaf.toByte(),0x9e.toByte(),0x0e,0xfc.toByte(),0x76,0x34,0x7d,0x16,0x40,0x43,0x80.toByte(),0x7f,0x58,0x1e,0xe4.toByte(),0xfb.toByte(),0xe4.toByte(),0x2c,0xa9.toByte(),0xde.toByte(),0xdc.toByte(),0x1b,0x5e,0xb2.toByte(),0xa3.toByte(),0xaa.toByte(),0x3d,0x2e,0xcd.toByte(),0x59,0xe7.toByte(),0xee.toByte(),0xe7.toByte(),0x0b,0x36,0x29,0xf2.toByte(),0x2a,0xfd.toByte(),0x16,0x1d,0x87.toByte(),0x73,0x53,0xdd.toByte(),0xb9.toByte(),0x9a.toByte(),0xdc.toByte(),0x8e.toByte(),0x07,0x00,0x6e,0x56,0xf8.toByte(),0x50,0xce.toByte()),
            byteArrayOf(0x46,0x50,0x4c,0x59,0x03,0x01,0x02,0x00,0x00,0x00,0x00,0x82.toByte(),0x02,0x03,0x90.toByte(),0x01,0xe1.toByte(),0x72,0x7e,0x0f,0x57,0xf9.toByte(),0xf5.toByte(),0x88.toByte(),0x0d,0xb1.toByte(),0x04,0xa6.toByte(),0x25,0x7a,0x23,0xf5.toByte(),0xcf.toByte(),0xff.toByte(),0x1a,0xbb.toByte(),0xe1.toByte(),0xe9.toByte(),0x30,0x45,0x25,0x1a,0xfb.toByte(),0x97.toByte(),0xeb.toByte(),0x9f.toByte(),0xc0.toByte(),0x01,0x1e,0xbe.toByte(),0x0f,0x3a,0x81.toByte(),0xdf.toByte(),0x5b,0x69,0x1d,0x76,0xac.toByte(),0xb2.toByte(),0xf7.toByte(),0xa5.toByte(),0xc7.toByte(),0x08,0xe3.toByte(),0xd3.toByte(),0x28,0xf5.toByte(),0x6b,0xb3.toByte(),0x9d.toByte(),0xbd.toByte(),0xe5.toByte(),0xf2.toByte(),0x9c.toByte(),0x8a.toByte(),0x17,0xf4.toByte(),0x81.toByte(),0x48,0x7e,0x3a,0xe8.toByte(),0x63,0xc6.toByte(),0x78,0x32,0x54,0x22,0xe6.toByte(),0xf7.toByte(),0x8e.toByte(),0x16,0x6d,0x18,0xaa.toByte(),0x7f,0xd6.toByte(),0x36,0x25,0x8b.toByte(),0xce.toByte(),0x28,0x72,0x6f,0x66,0x1f,0x73,0x88.toByte(),0x93.toByte(),0xce.toByte(),0x44,0x31,0x1e,0x4b,0xe6.toByte(),0xc0.toByte(),0x53,0x51,0x93.toByte(),0xe5.toByte(),0xef.toByte(),0x72,0xe8.toByte(),0x68,0x62,0x33,0x72,0x9c.toByte(),0x22,0x7d,0x82.toByte(),0x0c,0x99.toByte(),0x94.toByte(),0x45,0xd8.toByte(),0x92.toByte(),0x46,0xc8.toByte(),0xc3.toByte(),0x59)
        )

        private val MD5_SHIFT = intArrayOf(
            7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
            5,  9, 14, 20, 5,  9, 14, 20, 5,  9, 14, 20, 5,  9, 14, 20,
            4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
            6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21
        )

        private val MD5_K: IntArray by lazy {
            IntArray(64) { i -> ((1L shl 32) * abs(sin((i + 1).toDouble()))).toLong().toInt() }
        }

        private const val B64_DEFAULT_SAP = (
            "AAMAAAAAAAB5eXl5eXl5eXl5eXl5eXl5eXl5eXl5eXl5eXl5eXl5eXl5eXkAAAAAAAAAAAAAAAAAAAAAAAAAAHl5eXl5eXl5eXl5" +
            "eXl5eXl5eXl5eXl5eXl5eXl5eXl5eXl5eQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAIDAlMAAcw0Kl5bGmdzwg4huCJN+GJIGGTv" +
            "gQquLjcDyIGcI1Od5fXXSbxbeiZsSWKDzn8Dk3rh9hbeDBX/M4zK/7CeqrvkD11fVY+5fxcx+PfaYKDsZXnDPqmDEsO2cTWmaU/4" +
            "IwXZulxhX6JU0rGDRYPO5C1EJsg1p6X2yEIcDaPxxwBQ8uUX+ND6d437go1Ax46UHh4e"
        )
        private const val B64_STATIC_SOURCE_1 = "+pytTUtoJox/84iZ3pIulR4="
        private const val B64_STATIC_SOURCE_2 = "7E4nXv3y6DCXrnD74AA/HDmAAAAAAAAAAAAAAAAAAAAAAAAAAAAAEAkAAAAAAAA="
        private const val B64_INITIAL_SESSION_KEY = "3NzzuQt03PuGf/dgFnKQUQ=="
        private const val B64_INDEX_MANGLE = "AQIECBAgQIAbNmw="
        private const val B64_MESSAGE_KEY = (
            "HSQDQNyux6gmfCCZXX6JLqJYr764B5ovh3fTzjc+GxZBT06+YloAd8br2kuXGmGNMTIconibZnJglESGywm9OndXwXJhHTLHhdHv" +
            "5U2VC/DYGOdK3HfKVSgykyp7PjrUl/19bZVxJ5x3anzVv50O8g9VkSnPqlgceufLiyAHU6pZQDsDvjNHR1pPhjGNMPkc8aIEeq7p" +
            "2L/UwGt3wQWMman9PUTue2woQjFjh23SbUjMTpMxeycU/C1xXeSw+UuCdlLVAmy2z1f+sr+3MFZ7mz4+sEcQY+hyHDgtecR3PNHt" +
            "AkMDXLxXnkMCZ6GbjPNU5EbhHE/c95/0SXZPE5aGz/F6Aazk1TJbXX3uyr92+1DX7Jyj9i6+m8fID/K3O96KGG7Tc17pWo9mP/G4" +
            "SmLZwNIIE2HL862mJk06ewa1UVb+ZgrYOqpHSdN8w2hw0JaAagWQ769DQsQuUEyWE7UuTICijSPu4l549D1lynFPaJ5LQ1h7R5ZA" +
            "gYqYbAQzDy8cM47qoU+oN5MXHY0YqWobB3y2CFgfEgD6N01/uqUAa3J4nDPoQQe3wWebdrvdkT09R2mfCLiC+6GV5W9BeR4MtqHK" +
            "EQrihyx+ObyYpR6y+h/uc0LXqQlCwO/ERAwPb5cJCLxmMTP/yn616X13mMDSav0vC2ydq6p4THbeIb/0OigqxHS0qRuaOCFM671y" +
            "UaYV1J4X85QmbQdfkqqkTvLNPwJPBTXjWN+CfmoX8F9r3Ok6zwSzAUSH17ytPXSWdKOZ"
        )
        private const val B64_MESSAGE_IV = "V1Lxt1Sdj4cMEEhaYIjK2997FWPwBVh3UqkEArmjkpVotUYR+wTeZ2yWjvuMnbDJJweLISM2HnrcnQsRU1RpDQ=="
        private const val B64_Z_KEY = "GmT5YGzjAalUSBvUq4H8xg=="
        private const val B64_X_KEY = "jroHzLZa9iAzz/hC5dVafQ=="
        private const val B64_T_KEY = "0ASpYWukAIdoi18VFTXZqQ=="
        private const val B64_TABLE_S1 = (
            "Zqxgyx10mfxUIRXvRsxjVQUDF4AlhPF2b7P+FByeT6Ifc9DnCrZNMAwCfMqfoOW0X7C8nfP5lW7d0ne6HuwPwLGY5Dl/TihkvSQg" +
            "iiwzODTT6z2P4pvt4LUWCL+FzYYyPpd+Wnvqqr55cLiD+LLcaaRo/TpIXc+tV9lK1UuIbIwE8sTFp5I7UFPp+4n1N2phyY5S0S56" +
            "GPYHTLlBP3H6KYEaZ5DUUcimJpbB2663117/G/RZDtZiQPCpDSfD7sZCKxJWPIvoMXIQ2AtYgkNco5ERRJQJofdbbWXfxy/OAJPe" +
            "2qs2jZzjLQZJaxOvfXVFKjXhRyMZu6XCmgHmqId4IsepMLXxBnvgP7bWz7qg90chA7dvOJV6niOnj6JGbMiRMVrzxqSlk2UAC1aU" +
            "6JqIMpd5G0+wM++oSJsQXiDYLWZMgv3sV8q7vyQUHM5yCihnxNp4QiaAVEtDGebJh2D7oxNQiepdN3NKwj0i4zlquXE6lsBo9SVw" +
            "8PJhr06mvgQMUSzXa4axEn7VhMH+qx1jbQ/0mJL83dE+oW6Nf9sWs7yd+BV8qgHNBzQCrSeOdEA1F5DlROF2YmTDLv99dZ/SDt/L" +
            "ixo7H/ZfCL3TmeLZERjMrjwpW5wJxe0N6Sq0K7g2BUkvHliF+dBVWVJN60FF3IGM+oPuXIqyU+es5N5pd9QXp/Dqn4bmb7ArVqHl" +
            "YPmXwZg8FvLf93POKsVoP+dTcWLYyrjEBltQNcP19JajCmE2fYhwDkDLGPi/Y+AfSynHN3haIp5MRHTv65oHvK3SHPOrMNeZtkkT" +
            "GwTQdhIoipQh6Tpps3JtkhojZw262QBDXFTu9h7/MaKgIHWlOJDGaj0zTfuukdSFLkLh1juHfAHs40aLL90+8W6BjazCyKRfZRAk" +
            "3nf9UmRXnVH6LEWozV6CzyUtr36TNDImsRS1wEdIQYmyyYPtWA+mT2tK25uPZuh75Hq5Xb2VWcwLeWz+nIwVEbsdAgkFgKnVCE5/" +
            "GVWEJzmOtPy3A+LaDL7TqtzRHPhe89EJR2Wu9yAK6cRFwR2Gl2BW06HPkSHcxrCpWdCJztZVfSnxH0sARr52OC799QPCw5WgVzzu" +
            "VI78MPJmbTItQOYeJKK8ncXhBoCvJX/d2TGsm4oq5E4BFGx6qEJyFpaTQ6YOXPBiasDYySiUBxUsO1HvjHU23xdfDESFpFu3WJq7" +
            "/vRpktXavXDrGccIdBjg17ENN0oFC817p5iz4gQChxCDInH2tGgT+ZkbpUirYcxncxr7niZT6BLLQVJkb6M9+lpPqsjeUNJNj0yL" +
            "a5A5XXntfLmtd36Ev7X/btvs1Ig6nOXn6hGyuA/KgjWBn7Y+40l4Yy8juo0nNCszPzwj91E1D62z1IwX8L6RbjTIzL0gm4r1OxBf" +
            "fQW5a2NThwdSgh+34U17c8nROdgWhT0EQCqd/idkBs4dTpRVSrXpDeJPGMB0Vua/GzHV+NBUlwxxhsJH3rAwgNfNuKHBSN+YRMc4" +
            "bA7gEVqvVyln7D8S5NLTsYQtRkX/7Z/jIXx3sn7rLF5L2btBz1zDXZ56miiBaExt/Lyob2aule6kyn/F/SuZ9I379qMAHqmT25Ak" +
            "p47yL2lYPnKrMjacOiUuIkmmqovl74N4y8RhrAj6GdYJZcbxHKBbJhoUatyJtvOiExUBljOS52B5pegCCohZtHC6dt0LYo/qQjcD" +
            "+VDadUM3rL1KfPmL5bsL9uyag3P6NtJ02fsjbU+E3Qogw+5v698p6Om/in0WxH6k1hrYTEej5Px/VwPbNWEqbJRcEgTX9/MbhrGg" +
            "AM5kKz5GUIJoWBgHasw0DoiWt+/LLKqFD1U/BhF7xaZfHPU9dSZur45xPLy5aYwkdtpIQOry4wK+LV4yyv2bJx1gLyHnUY2ymcid" +
            "crCR1N5DuP/wl1rBM+0igUvmTVkw0bQMecI44Wt4Ti4orTqpCFvcnkI507Mxj2K6E3dTx1aTh11UrpWf1UTxRYkX0HBlgOL0evhn" +
            "pWahQbWcFMljUkkFCZCnDR4BGRXG/qIQts/NwDuYkiXgqB+rs1LufRgQuqLcdCaKbOzpOT7/3iGlbSV2lfYPTG9WQSv61V8F57+b" +
            "fGRe2MZIVzqcANI4CDR7bhbh8FCep6NL1gxCVIcxejzEB1OLZfO0rC9KiBwXlC70hu/aLUaPebi5k74/u9SNWnCrcz0fZoIkicrT" +
            "I6rrW6a8LKnbtWf87Rqw+E/7a8jCdeafnZCWrvJATlFJRVnA910zAhlV5cxEmfU28RGkKqg3IDXQshXZR4DPhRShDQT+xZcGw9fq" +
            "QycD42HfMs4SaYP5WAuMfnj9arE7KB5cKZJoCWCB5NEbth2RY71yr6DHCoSOE+jNIuDB3eLJmH9xtwHLd00wDmKarZoq1827olLb" +
            "Fo2ca13YqsSl/CsB4s9OyhfzVfjaAkxu5V+F9zv5bWb+CMnInqtcN0ALTbV9MyX2gsXdXnYi+hRFCh9ncaNJedbSOqeQgSHvls7q" +
            "DYukLnQ5JkvtFS+pt9QcVAdPjq9QHicwWuSHfj1pYcvTwiOfDB2dmEitBVf7DgDGcKyTuOl/E+vcugY8Qd7RtnvgEswDvFORsPX/" +
            "YpktWOMZwEpZb6Bqx2x4EfCVv2MY8pIQrkMPCYwbiCl6/Xx1j7S+9GXQmzJWcuZ3sqbVW9lGhEeAYGSoNvFRRKHDKLGGLD8gODSU" +
            "vTXoQnNoJBq5swTBiT6K59+DMZfu7OFELjkAI2CZ+hlKAspOsZBRVoaDA+VJG7PN1X93EoE93LkkzMjxP5+OeQEUW2dXvW/zVTgn" +
            "qbcxCxP00IhqMLqV1tcW4ClCtYDpm0H7eHPnJUDD25wK5Dxoq1MVXug7LWN1gpMI2rTGQ9PJNITFTLyl5kvtCXBSHMQfNeK71FDR" +
            "/PYro4o6dm1cMpivNiomPiEvncH5//LwiRqtpwSUIJffbEgshbisafiqkWtiznvqoO8otnrdv1pPWMdFy36eWZpy2XS+i+4PZgf9" +
            "RjNxR1TeBZIXEeNkN5bsBn2hXbAOjML1DWFfIhikbtgeEPemjbKuj02ih3zh62Woz8Ad0gz+lkox27s5h2omIKUyoQBT1ARxyjDp" +
            "Y3BGiUPuRVE42bz3+J9SyTvlKpV6uJnc1kuwJynvWYW6kcBWOsL1ky8VaDOQmi3ooBejzvaqGL7HxcgBmK8FFgkRHb2UHMFrWkEN" +
            "/HLwb61uqUlNgR/YeG2I6lVcpp2X3Uz5sht/W89em49pImScVBoM36vs9HdfC9M9zHas3hLQRE/XIeDht4J1HozVAijL5mfjPtp8" +
            "0fMrZUezA/7kkot78j+ktUJ08YPtQEji+usKtiU0tLFhhCx+0v01fS5mp4Z5Nw4Zc82uVxS/58Mkoo0HXRAPYsQ8BoCebCM2TliK" +
            "YFD/+xOOuagIxqmA/CFnVjB8pTw4kjQrICzL8yWX+oP1+K0OEKed1Z4qJo9mQmPysqZhaKCb4KrEcbxw5SJQRde1T8FSzVOQdJR+" +
            "tHjTBWyB5Ew5Dfde1HtNHRsPmD2c6W53q+YMBIZXugdryP8SrlUoFBpk0oe4/axHqKSF6+GNdsXKb6IG9BfYMwpOJJPwKWoIwBNA" +
            "mltEu4kJXIwRue9DdX3H3zfWGIvGwrMulYT7NR5Rcwu3ZW1dMi35XzsBo73aghn+sJ9gOhzq3N2/iiNIS/Hjke0vcnnRlkrJNmIA" +
            "7h9UoVknaeIxmQJ/iMxJ0L4+jtnDtq/PRucD7EEWznpY6LEVP9v23lp9MSobsWzkzW1heWZ13+hxuLW3zmjahr7TZ9CYXergQ//r" +
            "Lr8rD2vCiTyt5+3WLCWa+B0IqG/xPTnZHt0fgAKMzKlIITWeM/k2ABOZQLoBdKQjcNFC1VBWGvdJy6tBOuYYZV/jhbJKJrDhyvUp" +
            "n1lXwDumrOnICuValUu5Iu+Ih2Qn3r0DaX5HCfbXFl4NRY2iDlz0EcHERFXGepuKkjgwtnjYyf5ji48gEPooPkZTHO7wdky0En9g" +
            "LXf90lSzl89uBfLHkZBRpz80oGKu3Aa8TaN7LweEnNuvfGok7BRSGZ3zgQQyxdRPggv74pSOc8M3FVuDoQyqTpMXlrtYcqX8W5cJ" +
            "zm57nvzqZOZ5u3i/X6QNaU3ZSI2ZQ0qwi4HLWu/Y4LwOqNHT3iWGjDv+tgG1q4IK131MVxsXjrkTAB8HC4Nsro/KwF2m4e6JRN8t" +
            "8zxALNTjhTkDfjE/+U+TrIfWMDazJLcWRcKAXCfNrS+RfJ9V+FNHLs+qEmfcJv91ZlAGGXTSKhCWiKnx1TK0mxFL6e0FmK++HtB6" +
            "NSBYTpx2RiKip3eSOmjEVl707P0coDMhGA9l27hBAusjazhwsZBvKMxqx+U9c1GawxQ+3fBx9Smyo1Ri55X7pRXo8oSdbeS9+uJh" +
            "SR3FK380copCDBrJwTf296GUYwjaYLrIBMZSWUIujbpX6xBtUV8hl8L9uOkC7eHArqTIM4CPKudDsVKdO/E9lkApxKEJfEiyG5E+" +
            "CFheSt142awrMu6jSUHDEv9jyiMHJrf34yQt5d6l74E0+TWgZxUAkvAKhBeIFtUx0ezFuWQiE3U54Hl913FuZWmOtmDSv8awvehL" +
            "VeLYkNtv3Ec6zYkMlft7y5yG8+qKA6JGqQRTiz8drfRQep6zmx9Zr5mY+s9mDQ60ptSoajc8lNMPjHMnRataEeQcYiyndIOH9mvQ" +
            "wb5wWxQ2TvIgKBh3aLwafkTm+J/HXLv12iV/dk8LYda1bC9NhVYF3x4B/sxMGclU/KoGMDiCmnKTXc5DchRYjaTYBRAPBAiBGBy2" +
            "3qfR3O/XAbO58boOiSo0g0fWloICq0JmxI7gVUVMhL90YfORmFTBBne0ULBr5XbpIUilwFqQXPd68F9paB0p0xm4zUo5Pyu8IKJz" +
            "nlOPwig2inEMI0/s26Oc2YgwPkD2z8WpUmOMgKEi0DP84e5LhrfUDU4XLmoAvn9gnyzkN2Q1nctnrS14qBPyPK9RWeP7saDfEeLm" +
            "lwqTQUl5OnVXLx8lh5kWCd17lLtEHv6mPdqbrgdsOM74+ckLVl1v1ce1EkYkyvWybu0DTcYVO3CFfeht9Jq9JluskovrYhqq/ecy" +
            "6l58wyfIZf/S+n7MlTEbiBeECtEx1RZnoDX58JIAFd7lLSQ0ge+lByPKY+P3tybiVUvob9uQ2NJgto69sMa/13154GllbnFkucXs" +
            "OXUTIucqj4CdUrFDwOHtAjPIpK6XIV9R6bj9wrqNLkJtEOtXSaPuMv8Sw0HdSl5YK6zZeLJIfAkIPpEblj3xO6HEKUC7XMeffyXa" +
            "9Rq8aHf45kR+TjYUWxgoIPJr9oeDcL7B0JqCODDOXZNyyRlMzAaq/FQFVoVN/gEe32ELT3YvbLXWelD0rR+bs54EqUaiHT+LU4ac" +
            "y3sDiurzzTpH3PuVDIkc5BFadKcsYowP05SrRSdz1Ka0Djw3aqiYma9ZDWbP+s5XU/lfQEtHwuuXSgw9WxfGZXvM9r71QaCYTvyR" +
            "6J6TCgPL8IvBrxpN5A0pCJnZzSSqOaY4+x//1xuOSTsuvN4nUmacNb8QJhXfE7huB+qPHMCNZ2/tPNF2cGTzVveCBX9xD7ns05bH" +
            "bACjlHnFPkOuoQTJbZ98syzDz+6AiuYdY6t4K/EwL9BYYSVP+JtCAR4WrLRcvXPg4mI353rShCh1Ohhg3A4GNq2p2EX+75Besely" +
            "ldv0C1FZRpI0UGrI1iCaiPqGRBkSd4G3ttThSCN0P8oyTAKJWrr9IaJdCWuFVeWyqN3EpC3yaRTjpyK71YPaflSwnbUxjGiHKn2l" +
            "ETMMb5bV9s/YsqdmR7g89LzvRe2/E/V1cKAqy3fkgYkjO3hpyQc+OtJPmUuhka3i94/9x0Ff0c6jBWNMxpx+JgLldkO03xbgISDT" +
            "EYWODbdtH57KEvxqLTW2ldvNHqjjpV21MEIs/mV0g1NKujNywj8lMuqkhv8bvRAKJ6YiTRTD6aqbgMx8Vd0A18jQ3MBZbsR/BgQJ" +
            "Dzdr2Slh1mLyUVvsDp9aTnPavppWHI04lJ1nXLmsSSuMQN4ZbK9oiD2zMa6Q+Rh9SIIvhCiisYfFsAvxYMGSFefhZPN6+EarV4vw" +
            "GlLu1KmX+wM0RHtQAeboLpgdF4pxVLt5WAj6JOs2OV6TAVIa0lapiElcNiEYO3iB4tXNZ28KmSXETp6bG/1RA6thGQxDf0+ld6E8" +
            "1NDpJ4eWC+zIkHIooo3rTSA/sa8pE/GDWeNga/89zs8O+DFarZizSw1G8CM1e1jbw4QS/CRwy9EsnN1UpL1tmosQwqzeWwct+qPM" +
            "SMnk/lP1EWhKBNwqgLcuMj4mOe4zu5IibnVEArW/HIw4j8c3hdnh5+rokbKJc3rWY/K4dFA0naC0ceBA313TZoZBgvcwrmLFp0JX" +
            "H+VeK2lfTMZqwWymk/YXfvQeZblFqBaUHYoPCft8L452wAYI776VqtrtFXlHOgC8fbDX2AXKFOa2l1W6n2T581JTZZPHrAUwHmx+" +
            "xPb9oGJGxRleYY/tudYu25C+beaoB/CNFjFfxkNMVgGxyUAgOc5jjGjX9UGZsJo+Z9VReVSrwYW85aZ/HM+cT4c0y9QVA9OGBsxg" +
            "Np5QSPL6BJdZuKE8TUm6dAsahPzekdLi6jjQdqK9MiyOtHGWDVW17xA/XPc78WsO44p4grbDwvRb0ReAlJLhZhOyg2kk+DXYCYtw" +
            "R+SIp9ohnV3rlZsjcjcICisnyPkCbmQt4EVKV5h7ia5zDybzv9noHbezKqOvpLsYqnxEd3oMdSifgSKlEVoSzekAqSk9fewUL+fu" +
            "/kslb61q/zM6WMrfQt1OwBv7H9yrBukNspAk/NX/WwKwNBwxYpXoc1Q6oyYpM2TUrCVFXCOgfDsE6ojcs0u+9dsIg803NgD2oslg" +
            "VXsJG6GTmMUHtRPH2FdJ69EU82gw0Ip1WsRZKCzfEW5/4Zm79LeHj11mtuNjqQVT+zUtl59h8jzdzqTg2YDDGnmq+SriUa6xcG9O" +
            "Qq2cZwsBSIUgLzL9HuwVIoHtwr9E+DiO8P5GF1JtcuXx94QDdtfmDEGdUL1s7jmSXpQOa4bvHefTpqeRPrTID5pWXz2vuie4K6V+" +
            "nnq5qIxlzExYGIlxSoKLmy5ACn3PGSESH2kQTfrkR8B0P3fLFmpDltq8jXjS1k/GysHe6NMbEgK32ZMxFfxV1cGBEL4hsjznB+Mg" +
            "UZYDz8akNiPhS0/WX1NYR1KP89oPQyUU1GN93lntpu7kVoC4i4bwiaEXaWffjsv0jLsYdFsm3WHRHLm2q2SHdfbX2zQF/pKYhH5K" +
            "Pz4Ipy2gC8cNl/Ifdn+V2ATJJPV363xobh2a7054ACJtLh4WxF3AsbVGiPfmjWrxqUkT7MMsil5BztBySDNgs3vINyjpVz15QBla" +
            "g+CstA4G+GulRP8vevownMpisKr9TTW83MX7DHHqzaM6v0xmwpsprYWoMp9wlCsJvWXikII4CgFcnq6vmW87UPnMKtInbEKRGlS6" +
            "OeWinXMRRdiWHc7gq16myZ3/ES5ptTYS0I2GtA4cbkB13LfjFSMiJAkhpRdO6sDpMYWnGPwTvklQMLnBcSY8M7YvQWb9gHfIKed0" +
            "ioI4IO5GELx29qNzZaS7RPc/7L9sD9aVzPWx209gn8UlfeYBxP5cQs3SBqBImpKi4a6M9Gp7BMo5PUzR+3moRYhUGfPCYxaR4uTw" +
            "Z6ErhLKzxvII+pN+G4FLhyz5C+gnOjWQXRQecom4V1t6eEcCU+vlmy3tUarX+JQ3AGIqYdVS8e9YBXwKBzQM2mjL1N/TWsPHbZip" +
            "z4NWfwPerG+La7A+rTKvuihKQ48a3R9VO46el19knA1NWdlwmb0mfPbZX7icxOX7fUe/GXRrKxvxIzVNWBe9c9PC9WiAhF7NcZCB" +
            "mTM7qQVX/xrKz08C/dwdVQZOhm8s1bYIYnVMmBydsFN5rvc8HlCIqgehRYkA8OmfhXjIlviKDznO30Skd2Ev5x9ZEkaocCQMj5fQ" +
            "ND+raaXXDbdlDvnMmptarDLSFdYUiwmHkfMWA6Nk+jaCN6bs5t0nLvTgJbQgBGDJ2Gzbk1bh60izvrzFY9GNtWZqcm1+1ON6djoh" +
            "ELpn78ZRnkCyKeSDjMswrafiwwHuu+rB/iKUUlwTblTojrlBLRH8QsCgSjHtryh72kneW109CxiSS7EKf8eiQyo+lTjy6eFbQ6tK" +
            "hBcVlcAQjSVz35Rcj9wGx9gnr5bSuA9stfZGHoViLAP8pq6xZcOnnT8hgs3vlyv58cFaXi+yCRhnqYPIPcW79X6tTQrWVar+nHLX" +
            "bX8NcbPu5YB2QEEjFr/UdC2Jo0dqQsZ7n3DdilLmxKISRV8qM1PaBZ7jFFDVTCIxkow7AUkCtldvuQtmH2lkOaCkDqi3vLA1HGC9" +
            "+8qs4NNdzlHPDOgIIOx5vszZSyn99DwHfDZY7boT+t7/bi466zd6kJgayyaBh5MEoQB18tClkWvCSOfR4ijkT5nwHXhZVvM+mmiL" +
            "RNs0OBl3fRHqiIb4ThskYTCb91RjjjLJtEELZdDAyQE6wlMTB4cux+PyMdU17mDzbPHkdhQd0USDlYqBjQSdmTPG95HdCCFdgDx0" +
            "P4sMr7EGWyJUWWpShDYmGVwNtbvFc7MP9Immymlep1W2eWRrzgNKQCzX5gkFJP912uztmKxWpM0gRd8V2XKlJ/Yb1gpHrZw9SM+8" +
            "uq45FsTM/L/w0qo0JVqUZ2MSjxE+wZt7I7hfmqACHJOMWP47+uUaqWGy4TJRiMuSq++Flne5KtTcZn6wGE7iKKj9LRcObuefL3hi" +
            "behxHzij3il6V3/7SRC0nrdv2/lGok3gTI7T2OpQQjAeK4LpvUt9fIbIQ5C+9QD4l8OhT3A362jCq0YjuXO/FJkTvIqL/sow+lsu" +
            "qdrcyF/DQZB9sGwhy9Vpku/ArA84QH86a9PdoxUsJkqxgG9jQsEz0B8CDahloJH3u25HO+bz7OfrYvv/VT1EMj8MNOJQWhJZ7WrJ" +
            "12CkNXVh4UihhSdtA7amr2dcl4IQcnu3IuWUV7NTiAaVCnhN5I/bLRsaKui1vow2JFbxpccpFlGNDuCuJfbYk2aeC44XeV7FuE9x" +
            "aAiB+UkeBNEJvZ8gxCuGHDEZnS920vhUN+6t9M2J412cg3zPB9SH1n4ohE7Om0vwEd9MsroAGFJDPPIBBXTpcKKqmtmWtMz8xmR6" +
            "9eo+mHdYp/0dRd45o6k0z+oFx+a2RJpViIfgLexQahcpRb2K+sXuv1hWkCbefyyrWV/aTcRG+BXpNU6kLkemw/Y8kTqWHA85ew61" +
            "TwcS95Uy/mCn0hHWNoMNjxCwIeTwzWQAJOiiM4YqI9niwbi6t7GJ1WeX32jcTO/lUhQlPnLC62O+aXZuYn7n0HqMVBo4QaUDrrSZ" +
            "GJzzqn1XC478kkDbyj3t9ASNzHyBmyB0rELUk4sIK2VzoBZdG+PI/QphqF6fnm2vOzCzCdOhQ3n/4W9wHbvd8ngiwJi8W8bXd7mA" +
            "hGzxJ/UfLxNcSTH7UwGtS8vOHpR1yVo/N52FstEoa0hxZgwZ2PkGgkoCUejMJYwMGFjJMQrCy9tuAEqIT9oWH33v+mf4a+U+3jr5" +
            "i1YqA9aa/M04kpYPhoqBnj2PWWFSXylQDbqkB4A0fzdVYsGtgv8EuHjOsL4GVxItLw4C7dwnS0EIxWBvcr1erHnSHtROK8avXaeT" +
            "5ufRfvQypbG3xEM2l6ZMAd0Q/SyuhBlobJ9RLj+h2fu098fPHfVTh5gXCauRVLMocJDKNRqO5KCZwINaOeq5aqIR7vEwJvajI+lF" +
            "E7t1bdffIbJ8nSLVqDMUeuNmaXMklOxlBRzrRqlN8tBkvJW/G0LwdFxxd3ZAtuKJIBU7SVvh09iFR2PgPHtEqsic8wv+tZtIw41m" +
            "LmXRVvXrXAF4DgMwCN5sz9Db117Hw2mcrcuHUnsH2qhrj2+0Oqk2q74sTkeLHtkbUT+KmpNbYJgJSV3ddJ25/32sQYxQHffGZxKV" +
            "5uD0Y6UvgLa3wvYM/pd6H4VPgyj9D+wjPjGUWRAado28U19+fEMGV+/hnynpVa7T/JAzBMwt43COhjwk6kIUuHLyp3dhoL9A8zvo" +
            "u2gL0pHI8bXfS2SbwSF54gXA+lhGydYCpEyelqblqojwbn8Azj05SNXckhnK5K9aos2Z+xUqbbEyFtSJgrAKGGpEcdiz5xEnJiAN" +
            "JaETSu7E7TWBoxz4F7pNVDS9xXUiODeyK0Vi+YRz7CRsP3e2l2gmHwhi3L9GBVFZ8+v6G6c0JaWgcJU9b8N9MidfSZtxQe7qAp+o" +
            "uRnXrvbSNbOcFkwBHnPVLReRj91nvc8DwVVexjDx8KaTZA94M3WNRQsdzrr95WZOGsIsohLv9YOaauMutaRTZeCS/J3EEzna93by" +
            "L8ttwOI6dFYQib4UBxgADKyFDdB6S1AcIoGLPPmxBrLf57sJr9bU2URNt4yGzF3oowpuSt5Pip7tY+F+vH+4WFyQDslpfJn7FWDb" +
            "IfhyYVeYUv9UQCnIrYdbIMqqKJZ7NzG0I7ARQsU2OP5IlKuA0Ucr0+SCPgR55umOQ9gq9DuEa6mIzcdaoUKQmKjrpIb+YHEOwDM3" +
            "RttFapXPL3fsC870VkjH2Ayqb66xTv015rVmBdyfxv+70cIj7X6AiDIq5Ewatnz8qXlDWjqzy3ssNjm8JUts94p9LgMrrx1E4Mrj" +
            "O4+tEvYZtBjah4y+BBZkSn/WvekfKSjSnBfE6qFUrMOX9RskY788FV8xhJSdVW6WB0dT03qTt6ZlgWG6NKc4pbAiQEmFENfB3tXZ" +
            "UMnNZ5KjxYlcdQnUaCBr31j75VIPdgANPgbQYnJNCFnh75En51ug3fKePQrzAeItMD+aVx4UeIOyXVFwqyGOuLnM+ALwmXQRi0GN" +
            "JvFzok+CXhP5yGkcm+ju+m1mIf1+gdW3WajjFu6Q3lWGq11ragg9lP/8RlQmWpjFzlC0W/ahec3vXwaiiGxBae0utcg/e/5nCYk5" +
            "bnQBGHjxPr7rO6YOWPTCynBogGGvPIS9+ZMkR57dv3ek9y3s8wyFmk7ojLYUCm01rkkHKNeNcXUEmSIzTIKp5sS8ANLa6qqsuC+K" +
            "K17ZwBxRu7Mx4A3JA89ksts2U/uOukDpY8z68B8TMlxWOsFyfdgVsUOgb7Dcf0ilGeKfo63TZTAPSht8RJIgTTRCTxq5pxAqYimd" +
            "HjdLltDhh8sSi48lg5yXmwvHUpXn8mAC+HbleuQnwyORONH11EUFEdbfFyxXHXPGwZm9WtzzeSNucRy6Qnj+4BJdSDAm9B4ugYVt" +
            "8MfWdrg+NpyElXTIW0rKzx/6UgCsg0sDUBjZ+AdJcGcNs9ApavKrfFa1mBmdQKQCr41VGznNfYCa7PUFjEHayzwKj/2TF1wa4ipk" +
            "cqHVkooJIXWtQ7II0qBsrjoxqV+en8n8C2CCDI4R0xDXNzP/YaYGE/aUKyLY4+mjMofMZQElsSDl8U3u5FOW3mndsIjUZsC5u7Z/" +
            "5tF7aHdvY8PqYr8VJD9ziYbhLLdFm1TrBMbnoqg1zllXkSf7xO++KES8i+1RaxboNE+lxUf5FFhe20zffi2qeg+0TpcdDjj3PZA7" +
            "L0anwgOr/VGbG06eJcQKmWdv1c2B4jt4IRhcNohJVqka0gFSKROxryA/602ijXIoyJAL7IeW6SfU0KE8pXd/TwxDYRkkcBL8w4RY" +
            "2zV78CMNRrNLrZgxWg74zs//PWBrWePxgwTcaEr1Ef5TyeTMSPqjBy3eW8KsixBtmqS93VQsnMvR6JHn6tnhN4WPx4w4vxwCtXVE" +
            "Im67ku4zJjkyPrcuKoBCV8WnrmL3MEGCZoZd00DfceCgtDSddFDyuNZjc3qyiS+O+3wPCR2KFpRFqGW59B4XfpP2bKZqwUzGaV9e" +
            "Kx/l+fOfZFW6tpcU5gXK19h9sAC8RzoVedrtlarvvgYIdsAIW4hA8wwT0mwGQnsiYbjbl481PcNQnn/EFEHBC6fxWUM7GVYVJS3/" +
            "ZvuKjn2zzN22UcqScijX+BexZXr160lz2au5AzE6Z6WVlKJUAGvC9xHpHFd5qiFvgQLemaZIKn6LkcZ2Dofn/sA3StH2mAGEd135" +
            "oBKWvpMJpEuvEDKGXtpwdO1kaGN8abTI4TR4Hi/vWEblYtad1d9tu4Owvcuy0+ggKTmM4qgKLsdu7vq6K4UaiQfcPNgbaq049P2f" +
            "DRi/RXEEBTOcFpsw/DasySRNRK7jP/IfzkzQR1NVJqHUdZosUlzktfDPt4AjT2Ad5lrqJ4KNkF+8Ts3s4A8+xamjAfbnfK7Asjen" +
            "vUDwsTjI0ZI/mX0EJmiwa0GWz6AkpYiio2KUXTbB9J3vNY8MB5NRNLev6H6QSBzfJ2EqnE9ZF81QuLyFS+v6DXVgLxMjyRuHIUxT" +
            "3cNFf2eApPweRM7hMFpNdFcU7Y5tPna+OsXkJSLy93eRPW/HuaELA2b1Sai2gXkVK1Zs0BqsamSD0vnG2vs51vMIlZ8R3Lu0aaZ4" +
            "igatAMr/mnsSc4kyRwUzIKpx5mNllxBD4phyCdUpxHr4GDxY8czYHYze5R8Wug+e1Jtcwg6pyy47LLMxvwrqLe6CX9f+TgIZKEbs" +
            "20JeUkpVW+m1jYuGhP1u2dNw4FTjqyyA0nqfT0rK20j0FQQctr7qqVAzjefwyYd4WZjQg8sDYH74wjqc8e6j+XNc2j0ZQTj2Vkdw" +
            "7QUBrp50prDI3ZLDLfWhiQoSVSHy5KpimtyX4It8SR8e3ymxui7sIFKIMrmb1Q0vgiTAHZkYNdb8K3ITfQ+KvEtawQyFdWwaAP1N" +
            "Njs5QOZUCDBd6V4W02RuzfO/pJU/4mpD4+/36PtRZv8UdpOGJuF/s7dXkFORDowCcWWgMaWB5UwHsiNpY1iiqyqt/l/MW97YlHnH" +
            "RSXPtGhCJ8avuxC9d7iOnRfONI/6TrUoImdGhGvUG8U3rGEGCZbr0W0LPMSoPm9Ee6cR19l6QbuyHqs6cLyY/FVofLkoiBeVG65O" +
            "iUo/+GaqDW+Kn+JIf+b69u7xJvtzWuqmvYzKfXfURPBHD/9NESkvIiBZvgjOwCd2XWISJd2xj/LIdLV4HxDNAtwufl+dclesMTvX" +
            "LZbjoZeEDqIJpG5bPt+2PNatcY1g3lzVQsfBM7TnRqnRxIu3h22/afQcGCHvT17DJABYuuBqRSOF6Pd5Z+HbyZrSGp5hQIGU/unQ" +
            "87BJKh0Fr6fCUe0MhlZT0zWZy2MDGeRUFZxsdaVSQ9gKZBaTz+UyawSAASw2mz3ZoILMFDlLkSuoozf1BgfGMPmSZVB7g8WOOOv9" +
            "s5ATC0zaNOy4uNEwVWCqB6wAipmv7Zgj2Ujpuj3PyUzbUtBug3+j2DJ6xvyBv9MrHGxTeCnOwAawNT+iWXyTUXAg0gzDHhF2u4Kz" +
            "qORUffUo/+D49OhxRuxXLiwhJx9D8QFJ/kraeXPEJrdyZlvylrJ+NKUQvLVPdJGEYQOkaPYxRIdAoBWbGYZea5z3PsgJCPs5raYl" +
            "n0U3tuI61EIFHZ698+U2gMuNdZ0YagTWTVyre2KSG1rqFw0awoyu1zOVOCIPjgplPOvBJEe+/d7n8JqPTm+QFNyUx23FlzvdXViI" +
            "AuNfzKmhCxNQQeEvFhL6Z7FjibmFyt+n1e9pd/nmiy1LZO60Vg4qzQ=="
        )
        private const val B64_TABLE_S2 = (
            "qw21yJ3tEVBji4N5EnyNI6HrTObSU3ti8BQorp6vtozGs4VAlG0yWPf4hrHd2/w3W6TuRicaQZOJ3wNaWYdg1eW3wTzOH8JvNglf" +
            "4BBSSmFL50K+oN4tqZEh/jm5Jmi7JexPlwpO+4FJXGfHHBe4pxat+WnkPgDZrD0uR9F0HVQHm9NWKdymyTOcKv1y9Qt9IoCWBD/p" +
            "LzRlhDijK+EkxH9XwLTqykWZkHW8cbD2G8ufBv+YINT6mtCKGHCyXhM64zVdHtjW2lECZgjXz/EwLGuVqvK6w+94DI+iTURDencV" +
            "qMXzBfQOD1VIv+K9kn5szYIxO8wZbmoBdnNk6I6liCjvMICqeTeor1P2Wrg8z7HxThgncFtDAS3QpvR+0w7fVj8svUUMZcB46LwH" +
            "yBEv9dZ2TVi2qQYNhl79NJDqXxu/OQXhnae+j/dd+rBzakLDaJKacjKcbQPZpBy6QQD8jEsSzpjEcZZIV/+1SoJQCzagl+nmJu3K" +
            "zFGUotdJI3yFXLOeHWZrUlXju4R6af7Sq8YZdxM9IeDeD0wk8kDLx8l1YmcQmbSf+Sogk9x7fwjd865ZRH1vg6zi1LkEHh/lFLIp" +
            "lXTVNfA6FYeRMyU++C7sO40ibBrkY0fCihbYt804YQmbwSsCT6OJ7heOi+vFMWCtZIHaCuehpdFGbohU2/uDIQeV6jw3LIdmoDvi" +
            "KMcnmARV0N8qyqWfMP4p9nF+CAWcm/zXI5n5idNzG12xORBUfLfDyemaRnaTcr/1s8gYlmjxqcC5e+yMD06hQEd0eTbgHV7V21LZ" +
            "ZQHUC/LMLzOBzjgyGs9pbXUCZ3CN64umqxbwxvcGDA1LVuG8kb5vfeii5U9Q0WF4F/OtK6ydj7UOqMu27p5TEohgeoB/ESCOp1hF" +
            "7RkkkELcilkAhFrWY7DFQ4Zul1sx+/SyhdjeNP/kSL1B3aOqLiKSOv0lurhrtOY/whzNbMEKNeNcURNiSa4Vavo959oDPq9ELXfS" +
            "Vx7vJpRMTQmC+F9KxGQUH6S7R7tO4iispdv7PJQkbb68I8Q54LLHassaWuUzDE9kFVf8bBOoBdzhOytCqTgYUdRxSpIg6f6ED0ti" +
            "wkxZvaIZEknjpO5+Z9dWLav1EbOJm6qwza4IFFWY6IZ8Zo6IJhd560NeoUSWIh8GX4zaZdBcgoBFw7Y3XZFog7Ty/fky2N6v926Q" +
            "6n2/xqdICYp/ckFGWBvmMN9U3dMN0gdjNSnK9DQ+yIdrb8kcdmEEc6CN7YvA9hCtCwoA8brnUE17abiXkwEnhSoxOuw9pmCBIcEu" +
            "5NZTAp6jzCzZL/g2mQ54d/D6nZoD/58l0R111Y8WP7dbxbF6UkCc78+5dJVwHs6182zKcg9aKtaXpExEvtW7SuRmLIshFZS8pTfT" +
            "72lZaHFLAXRCh1Oq9Z8wP0F2Ghw78JxjKYHg3YZUThjEnZ5ApxIicAb7CdgFqPHOmCfXlY2mjCCFeWcZ6m5W5jn+fuGvfOIriFDN" +
            "iTxGjpugANvQf2DRaj6uI/nHHmv66YAWs9qTwFwUke4bYQ70W+06tTLMuuVHUcP4LujzokP/ZOwm4wO4kAdzLQ2CXleye7Z3MdwM" +
            "WME4X+cTPV0XTd+3dZnU/STymtkfER2WxaHPEAg29+usUm01fQQov8tIZYqDhL2w0m8CNMIzyciSj3glelW5qwpF9vwL3qmtxrG0" +
            "oy9JYk+tarUFL/yyLSrWc989uUo0dMudovXexoSoVSNx+1aLWtO6qTjAieBF/W05gk2UqnBT88jdMyyDiAPbeLEVb9qeOryAZBgi" +
            "Owpy2H819u/HRu0XH/e3GeiGXCGZP8SFeQnOl0sdQfQTzdJ6MM8H1Y6zJRJsY6NoT0nUESdSzKb5ANk2G5jj7tfQZj4B/+x7Vy5D" +
            "nPKWuKRlW4rJoXfFTkJM8OfilRwxGnyvpRZZ/vqNWHYr3MH46gYpZ1E8gZuaYJE3rBDxULB1v5ACFLagu32rab4Ip+mfYebCRw+T" +
            "XTJIveSMHkSuh8omDGuSCw5uQLTlKOEEX49iJCBUw+sN0V5+lDYQgv0rIDuQcbcs9T/QMI8TQsfIPd2yiCfpPuFmaR8Si4zrwDSO" +
            "7p7EZAxKpi4HQ2ug1N7+jVFhhGWo4qTfD4F/5r7Xrmz7mxhZtldQY24h9wpJwsxFznIWwxzl2zgkltkvJQ3YfnpiFXBnmvycsbwB" +
            "59HgERsaXEH2q4apeGr/tfJYR8Z2bwDkujy7ipiiGb/cofmJRAWfd22XaAY3mbBPUvoOM4dVy51OF5NNwXSn0lSReYBMJuzjpZLP" +
            "ySPo81+qVsq0vTk1hS3qMq2vfKPxKNUL2nvWHSL0S0YEdV65An3tKvDNFCm4UzpgxUAJ+DGDW1oele9IXdNzAwizrIxwhSnjZ24Q" +
            "MPdf76Z1d+gP8it5DKEA0ZEu+MeEr96cN6fYY84XKvDgiWLz05ofuoFZ6yI1T8SAqQmHknZp0tmCKG8ltawcneZgPtp4QlBhewZl" +
            "w9+eUyNNt61FQ+3csiCIlWqPXenUzZRHEa4bl0lLjgh9/JZao0h/OTYy+RMVZDylWyG2dA1sg8JBtLmKjZPQLfsUnxYYxhnMqP7i" +
            "AT//9QNMoKQC172qz7hrRiZACz3bZsDByzpxLJuGsKJzXFjK7E7h+vEn9m2rSuoK5S8dmMlVaAfnEuQz/VLFs7w7MVZRyDRU7hrW" +
            "vh5E3fR8kA56sZmLVyQEcr9eu9UFfjgBpx9iN0e7+skhKdO41ieJC0HmTHj50chavoIENAUcJmwZL+o+x5jyXVIsG3dxVp3xDkTs" +
            "jbDrOSN1qfDzLcp/Tx1rlmS1aMWco/VKuvjgy+FN6BQKdIcDO4tUkxOMwhGPRuU9oORRK+P2zW22vRINvAdTw06UqnMGl4Tte963" +
            "/q0xefyDdgxjmTaAV9hfodeIKjyulUOFns8ukgmBS45u1f1qHkBg7zM63xbbGlyxYTWsVTKKflAweiCy2hj0uZBJn/e0cnxw+6jM" +
            "on1lW5qGwT8AWBBpRdKmJQjn7unQ3b8Cb1mvXqSl/+IVSBc41MZnKJuRZrPEwKvc2c5CJA8i9DPsXHal63RzjyqGZOATbS2SxPus" +
            "h5/d8Qx6KKIP0gOK4/BhmdC5HKQ0YNsUzfMpCqqRhGp12tFagiHoTDaDx2Pl2T1Be2JTK4EmbK+2nh+0Tkau7kCx3wV4wGad3CBQ" +
            "l84SRBitSpSLI2mWXozX6nxLNTr6MRYQjUh+C5X/oFmAb0LBureOiT9nWKa1Ig53GsWrz+H9PALTkPgunBcbFam+u8xFaEMl9vxP" +
            "AKej1AEvcoWYobNfcD4IZdjCwznIbvVJqAnpLObJW03v+eIk8jDnUf6wxji/mx5WygRrEeS91Ucd996Tf1Uyy1JXNxntvHG4XQbW" +
            "O315DZqyVIgHJzGTtSdYjoWeNdQSiVCadZUqtudibZh4Fy2CTJtEw8y6ty4pTmWRK0s7YcGp7wOLoubOBXF7Wyj0xCHADUcBeqok" +
            "2kMbcgvJXj69/BPy9cbLhFKv7Gdp4GvXs2a5QH6dgTN8ioCofdvfx7DVwj9ZORQZpEJ0RbS+v/nkUw4jDN3PWhBX/eJj08qlQR+Z" +
            "Hi89B7waeQRcLOGgOtLIMs2jkjwV6vdfq5Yi8G4467I26GTRAnfxNNwl6YNJRgA3amyGTVb6D/NvERickCCIT5cICtkGVI1wrn/e" +
            "c7iHUe7jodD7HKfYSI9VaLGMHfafxWDlrF2UJv7/uzBK7fh21qatFglmmm/DCY2E+todtQVMn50C5RjBk+ZL6jt7xBItbkU0dt1N" +
            "Mokk/cAaCmOIGTlw9VBrswHI36UuakPjbXicgzgzaMKFz19G9ncMitQwkqi6i5Hsjyk1dLnJp11Hr6kHNljKYn+AZbcDPid+rftE" +
            "8X2joWTilxZ8sEmildPc2BP5/47WT7HLXJ7nhmkoq15TYGd5OscR/nX88izzJkIUCOvVFR/ppkpO6D1XQCVSgazMquHXMYwqKyHQ" +
            "m8ZxbFpImbayIAakCxAbzRyHQaAA4A/F93Ijv4LtDfgO2Re4L1lW0du8uyLevgTwPFT0rjcelnrkkFtzYb3O7phVtFE/75TSK401" +
            "SB1tkdDjCwP5kvwNoyFrzGZS0/vicJSoLh4vNgxGMwXAFO2y2Hd4BjFdW3y32yRuxqeawRMJX4Pa2QfgVWU3QbxOn0LvtonfYJDS" +
            "yuHLZ8I+IF6tKRGhfrk5pug7pWzPF4rOewHJ3OdHnJc4J5YteelkvoBZLL2ux1H0ndSHG1PWqVwmSbMcqn3ydYv9ogAWhL9pr7Tl" +
            "BLgjq2GkRP/XQDRqSsUZEPU88TB2m0sfhn8YoFR6GlAKmPAy3pO6Y7XdnlhWWtGC5ohXT3GwrOsVKnI6Q2/4jA8izcTD+veVKEVz" +
            "hXSOj9XIP2I9Ev7sTQKxu0yZ7uqB9vPkaA4lCPo94lJ4q+V6fYEkiGruHWMjnMr1oomR0/8CdCasAdwNhO3+b5fetxKqOm7VGsP9" +
            "JwSkn4pke9TfVIwv5kI4jclt69czT3VsXSWPKGKhuJARukBIoOBOv9ELds5ok9IuXpnAHEoWo0SahS1nmFCC2eRyRTs09D8YHoNG" +
            "cAWb8a5XjmFMz7S5gIcxaVaouywAeRTLpcHv8zIM3Z72IJIZFRunsLXCS2ZNK/jyQQ6prdoPIXyLlq+9UX4wBmvWzM03xmD7R6YH" +
            "5yLox1VD4ffsKvw+6V/wvsg2sZUQWMQKZR/qs9tJE/nQnXFbPMVcWTkX47J/tlMI2DVzdwOUvFqGCSk/nbspVoCLkDvaHIdelHub" +
            "JLjpbGOWdhkjjEKVSs3CtLkgJ0BrnyVFNW/Pp+ENhazowAt/dVUm+sovzgNJD3SkKtRNFXwFx1Aws/Id/PvIxYpcoeJpZ+5l2b1o" +
            "t05wk489coSOpnPV0cm+28wxVzcaF6pMeku6sLH36l0ALQLTwVQeWfPsbd3Eq08RlxAhMwmyFHcKUiLvrjTcxjzDrZwyG+T5UaWY" +
            "LP5gNuW8OOZq3wx5/zrSK+eNR0gOOWRiiENY9AH9YR8Wkp4uhkGZBgTXCFqDfqBx0H22iV/g7a/e9RKp1kaBW2a/ghP4kctu66JT" +
            "mijw8bU+ROP2eNiooxgH7xPmSoAEDXNTlDyMxRYUi2yRSBpvwmOy8k2bpOfMvf9UxLsArXRJk4PqAZCw+XzZ4jqIQVYsp+PKauTx" +
            "FQqxuuFLDEbWz3/+hQNduRshMwIYZQagvP0wQC7UziYgjr/RQ+v2Cew+ireu9yRyzXj0Kijtax6f9TnAKxxaVVGacHYHX8Y4QtUX" +
            "bg/goSLX2unu8LNOmHf8dXuleq/LnYFiXJyWYC/Dx2G03sms2wglRSNoXrgFo6KoWRJP+OXTwRA/O6mPLYKZkkSVDsgpiWmGTH77" +
            "qjYLZIRxh1CeMabQ31hSNTKrVzeNebXdfSe+lx/zbRnS+ug0R2cR3D3YtmYdW4kvl+q/zzNyQamhWzBerwGDyW7E8HFZQNI2Coy8" +
            "jZSu5JGnYrZPEHrV2qST//neFXmGzGQFOGOxq/0heHulQvfHleMe7D3gTRQrfcIycGhDacVgnIL8D4uzA9wbmwRKmQfObbUobNmj" +
            "a35F5T41moU0j9tLxhwi+44fDGXzVj92JbnxdAv+hOsRvgjfUNcpXwCitCYdyw0WR6YagQnDBuZddeKWyOhnu7JXnlOS1DnpvSTd" +
            "ugL22LjyqDpSkHwxGMEXfzz69PhzIEQq9e3TEg5Jt4jQmOHNWi6tgG9mYVhVN4rn0SfWLC13ap3An7BcTu+gExnuO0xII1RRRsqs" +
            "h6p2sW7e9Cdp9vENqATmYpHvrxBGeS4FHV9zjviqII1QgQhhcuMbUjueJrbiWZZPcauIKBMG6PdYU9gAo2rOtAFF4Wdbv8P54NGp" +
            "A6TuLTQcnTbMxCxswjNdh/pC5B9eotIVTJDGmi/IFgmh6xTcDlVo/sm3uHizlJIPyvyJF30i2wLtwEM4NQwLveXaJDegjPWYRylN" +
            "Y3++gFESeqwelZmXKzw5Tsfqwad0fs2CJSFWg63wBxojMd3yvIrnWkBBu0rsd8sqi2uuZEvZz217YKZwsmXTfDJEuj0ZnNRIhumT" +
            "Zj9XxZ91XBH917BJ0NW1m28+8zrfhFS5//uPGDDWCoWlF7WTAX6oo7gT8jSvdrxTswyQwURLvl4xC6RqvWLl6pyRCA9oQ7cNbR1H" +
            "54/JJa2EwOgjV119DtLiB+YrYSdcjAL8ZT1ULe94GJvaNdTT4O2idInKQU/GTfGVQJ9mWLunFVqspo5b/fnhlvPkGX8fMj+CZFJj" +
            "kpiZ38J1KAUq++l8NnHbxEX17INnOb84CRshmjxfInoKx4Yc9O4U64W0GjPM0XmNsATWSB7NlBDOQvckUdcS+gPPpW9gJhFMSqBr" +
            "cNwp1Uk3Prq2Bq5psS4s/yByq1aIWfhVnqF3yMWH9t06gf5uqXNOl6o70LnjRsOKe7IA2NmdFmzL3lDwgIswLzTIPZFb39aoiE/n" +
            "Vx7Nz1C3SpPBtBm4aSmWQH88F2Ykjx9g23avkkhYMdpLayKnAjnhU5qN93w4EbE/Ks7RamE6kNedDRSkJV7YhmLA+ujZw77de2cm" +
            "65v1DxX9+1VkCpgwLdI35VFsdSz/qRajL/HzNrDFRC7iG/DHgY6KQaut3IQd45kOzLXUO3r5DAEyNStolUOsJ66gfqF0EEZauYdH" +
            "Tbv0GBy6bwUSdwDT/p74s4Vj3nh5c4LJlCM+CBrL5OByVPZZQkmfTtUT8lKyXZelIHHt0L9fqlyLRep9CwSDie7pcIzsVqJuBqb8" +
            "ZUzEKLbCCSEz75y8ygfmA229xoBb/UU4bR3hoJN7c4nijH3TURu8FiKji5IA5Nhebl9GfDZDdbBkncKoBwh2QS0rDMerVB621+qx" +
            "Y3kv86qpd5AlFUcxzD7vMp/G+a8Q4KK6kbsXsk5QLt1ZYdEOyUnWmEvVHL9n+r4Lcbmslzfs50hX5l0JmRTO8Clczd63IYTtpPdr" +
            "I6bZLFY5w2zaDYIF+43ScGb0zxnfxJV0yFPbEdQ0j6cwRBo6tWlghUyBQAbrO2/2D2jQJApqIHrogEKu48oTxa3uKCYqofKW+Cc/" +
            "AcDcm2VaAkozH4j8f1K9tLOKh+VYNQP1BP7/pbhPEk1ijpw9csHLPOmemvGGg5QYflV4wAfYaEKR30BHux6yUNQnWRmm8M+Ys6vp" +
            "xThOHJY75je+18RVreSNKJAAVO8g+ccdPp6lsF5B7uVuthXceAK381fR7Ql1T1ZnH7USWJuCqiuAenKa2nSF6zFM9FKp6BRko/om" +
            "cCyZfqC/F12iarjj3kh/AQ7OBSIkuXxKP6HLlG20W3b1joO6vQtTbJKBFjpDLvGf+9XJCDbnpMwaqCMvIZ2Kj/hxXHcRwsh7NJOX" +
            "4DUbRrGslYdrRAo8Uez29w38WsF9nD3dGNL9b3nbzdYQxgTTZcqE8gyLrypi/jBfJdCJ4XMpw+qnS2EG/2ZjAy3ZiEWMaTLiD0lN" +
            "Oa6GYLwzE8hqTN6hd3xnzC3rcKljjGzTTx6blGGB7tR7tWK9OjVDTtfQt5xo0rLCmDhQFvpyWx83/IiCotENPdg59L74g1PdI7ri" +
            "i/Iwp8dEBeoLDD8yfatWFZ6QGZIuSp9AuYdkeMqFc3lRhCImPkksO8agwO3gXbuNvE1HRgAdqvfa9SQ2o+muBBuaKjNcuOZg59bE" +
            "/kXjgP2l1RhZwysxyzRaa8XsEw6mUm/bCZfBEkvPEZ0o+44IzSXcEHqwv/nOk5V/tK8D9gqW6OFladlxtm7x8yD/rXSJV4YnikF+" +
            "qBcaWCkC5V4hsXaskUh15A9mPJkcVaRt3wcGQsmzFAGPL19U7/DuEudLgQUMclKVPY3EFxWKbZBJG27DYrPzTJql5s28/lXFugGs" +
            "dUiSgusAkbH4fdjjO4lAVy2m4str5fAUC7C74EoNR9fOfv+EAly4GiAyAxlkB6G9/DFBL9XPJyGPvtBC6vcI7T+Ltq/2JXPMefUr" +
            "KexqH570OMEqHVtUUJtxdwZexzlD1BZvDuGgI9bb6O/xsk+Zdv10eqR7rsqcgGNdnZdhLsLGYLXfyK3aCSREImlfuQSio6lYE075" +
            "5NLAET46qI4sg5iTRZQPySiIaIdNf/qrNwplhXCGUZ8wp9HeWVM0M6pWNox4tNx8Jr+WHvJsGNP76TVGZhDdPNm3ZxxapwG5xJHh" +
            "HVxvh491HnCBL63nQOreX3du/BgkopKjuoDKv4lMmGE+VPv0ir3R1/A7V6jiSisWTZ+F0w9WVYts2em7zTDCE85jOgVT7BxeRm1H" +
            "606yrNIhpZ0t8jW1KmS3KeBDmwZC941FUGvLEBu0qxqh9WXoMgzVoDEiS914EVgLl99aJdCqxT+QJvF++QdxLoyaCDPlIzhpiDSv" +
            "J+0oyHNbzLjmxkmVnHmwfbz6F8eTCvOULNj2ltyGFHy+Uh827zlREtTa1l0OagTbw/08IGeZpv62z+N0AIOuQUhPdnsZpMn/CfgC" +
            "A1lEs+6xnnJgwY49N8AVYmYNen9o5IKphCjvMICqeTeor1P2Wrg8z7HxThgncFtDAS3QpvR+0w7fVj8svUUMZcB46LwHyBEv9dZ2" +
            "TVi2qQYNhl79NJDqXxu/OQXhnae+j/dd+rBzakLDaJKacjKcbQPZpBy6QQD8jEsSzpjEcZZIV/+1SoJQCzagl+nmJu3KzFGUotdJ" +
            "I3yFXLOeHWZrUlXju4R6af7Sq8YZdxM9IeDeD0wk8kDLx8l1YmcQmbSf+Sogk9x7fwjd865ZRH1vg6zi1LkEHh/lFLIplXTVNfA6" +
            "FYeRMyU++C7sO40ibBrkY0fCihbYt804YQmbwSsCT6OJ7heOi+vFMWCtZIHaCuehpdFGbohU2/tszuh6BdPYw2iJT9QNxyjId+u6" +
            "PzDFJUpw3xHGGZ6R5+pzdBM4zHYWZjyc9LJe1v+7k1gsJgZ1qZl8nVAaXCf3eYceRi9WlANj4KFOr6ibltkP8rE6NL02iu475B0j" +
            "wNxuIdfd9SCGgprtiJ9iBGRJRPkfKRjp4+KkuQ5TflGAkgdNCqC/Po6X+BxCxENyYFrhRyRZAXG8/WePlW+Q/s9hSLeqAvbLf60z" +
            "Zbbva7U5jF8qrGmBeLTeFBtdajcx2xALp1KuMkxFwc191RLKVVeEWwnQLfMigy7l2gyzvvyNpkH6hRXSCDXs0UCrwpg9uPEAyXuj" +
            "ouZtF7ClK4v78EtUKdUgjEbCy7WVUvpKA9DSTapXjtypBKV0NItdYiEKezmSAn3Ga7KPVUUsx1Z2P7ofJPxOh5DqYSUMrCI308x3" +
            "fCeNyoAQCbk4Q8Wbf93n9cTeo8Bmejv2hugSCODmSHkXhS0wzyr4THFoMeK0C74y7O4rrdhZM/8G7dqck5dctrDBmQD+hBPRqMkm" +
            "Z+QRHC8oNnWIXrE6s71jvGkNW0ekmlpQpukFAadyGA9qHc7jg+WumH7DZWRun9SJPiMVB9b5/W9J60RfVIJTyA7vT69Airg9bPDN" +
            "okK3QZZY92AWGZ6U8/RtkfFLv3Mbu+F4Udk1q98UPC7ygaHXGvsecKDbnchu1qv+jnIzAOjgGnEf7kDCiC+FsTAYAZN3S839zNXv" +
            "pdDmI/cOUTuUm+XSvrifVDjHjSVEeSLw6rxgOTrkA7aG1KJfrXyhDFVqPINzMSkCKIQh3cO9TsryQp1a2kUL2EaPLPRpLZjiKj8E" +
            "pH9028R1zpoKh11jus9eTSSyF343ZPiwNUq/xapQ/0meEZZoHkHj9WdcikxXBudbwEiCR6ccNKPXiakm+vMW3xLTlXio/GWc+0O3" +
            "mfmz6XsT0T1wWYBWPn27tbkyYQVrtKySU08I9smR2aCMG2/swS4nIBkUdsumkGaXbWw2K9yB3vEdD67hUliveg0JYhUQB4vtxush" +
            "5jmJo3A+oaZa/1OxNca4+EcRLnlSSggk2a/9d9oH1l82JbRMBWzJceG1DsEYJvzff0RRv6APBI9X9D2Z41YStjAM6JSut4b+VPO5" +
            "emNLymGbk3s7lWQK0K0Vs0gJ9YVCG8eRzXifQV72vEOLWQI/qZ7g7y/kw8VYnaveQCp1jFW6lxRvYltc6rKNc2D326LPEH4aNCjp" +
            "1wZFLftJws7AfGtuGZC9lvAjKZrVcnYB1PqnUE10Zoql692wDRcW7B27IJx93Dz5MxyOmDosN/En5TKEK2UT7WpOy4Mf0b7EMWgA" +
            "ksgiC0aqgOceh4LizDhppG2I0wPuqKzYT2eBXdLy6Utt/4BWXUbtDMpRiEKtTfJuP7q1QKDP9VqUQ5wbFGJv9vGWvUnzk+O5GXE3" +
            "21N6PhbdqaOD8Cwc+RjVn9micvwCm8Oq0xGG5mUkyyotHhNcinc0v7E4sw9rvmGYpkVZ66RSWHClAwcfaA0a54HhzMF8mqydbGZn" +
            "ITyL1vvUBReCyI8lOrsLEn2Zx0HG9+XfZMKh3IT0OXjiChDqFXtK5M0yL4dzTvootuAzau4wvAnarynsBP0xW5Ge2O+ytF6VjiLX" +
            "K7fJwERI+FCXT9DSAd6MVah2pwarYF+JNjt5CCPEfwCQV42waVTFLkcduD10hUz+Jidj6JI1IK4OfnXO0Y5yhyvhZWwSMvVd7aR3" +
            "deoN8Cl7DqMC05Ms+sWGrdyeNaXaYcwVKPLii2Dx0ZgduINb6SA3TcaCqwuFkHRr0NuAKm0nt64en+RiPNh6QFJjeQRnwd2cUSFP" +
            "ta9HQe/esCKKl2iNX+vWz5ZFE6wZlUtJjAp//pRYoUp9OzQw+xEXZj6nWSO0dg9ugcBDtruIj5HSL/kWnRQaxBvOqvzgAz399wFO" +
            "oqYA1b+ozbppRCRCCT/ZZMLDyThzLpmEsqBxXlrI7kzj+PMl9G+pSOgI5y0fmstXagXlEOYx/1DHsb45M1RTyjZW7BjUvBxG3/Z+" +
            "kgx4s5uJVSYGcL1cudcHfDr6O4dVxhPcibjHZ8m8gihEr9931AVJ9n0H2cr54QgpBK7YZa1jwiNhfx9+Anx5zxVg9UunWBEqnTkM" +
            "VqMSv2maanstJzTLmfQ+gA7RkHjm5HagbvMrM0E8PUqDc1CmQhu0C5YYSAPoR13NqoYWvWL7uzJv/uePHf+3pA1f11KUbHHIsiVt" +
            "7NalNaHSwEZAHCC+T+658Oq60Dg/ii4PIYy2XEPV8mhN97FX0/zaxf2OZqvjF4hykqw6AY3BhST48e9Zl2TOi3WbW1EKNwDew4F6" +
            "nuvgLJwen6kG4sxwXia1WgnE7d2iGpGEsCJOLxCYRenlTHSVk1TbNqgwMRlrs1MUQ4Rb68ESXMPEOJ0x01ek2polc0wbMChqRrvN" +
            "nxW4ZbQ9VEfWLmcOqxOD12yjekSevR0mM93CbWbtNZZf+4E0cNRSbor2zNXknDaR2xgBKagD+fEZWfcGaLLPd9Eqa5fnIHml868a" +
            "/SM8lN4h6TtgXcv8go1NhqGnOv/JvCJIF+432PV2DQA5PojQ7xEClbnArXIceFZKi7VkJ0+ZK6Csoh4JDHvy3/SSQUv4txAUY7aY" +
            "xTIvFgTox4m/0m91dI5/2UL+H75em1F+7PpYTlWTRYdQ5kkHcY8ILKnhfbPcplMKYvCqQGkkyOKFfOXggK5aC8YP6rFhjMrOui0F" +
            "4z+wkMJgRtSrfXZtxifheqNphmbZRRSRnmuL5N5xv2i3MD9JRN3avZZi2LjIkjJaHPB4URU99oKIqNsHN9Iz/rTyiVnXKbDogfg6" +
            "rc1OD+ABBjU4d6FcH5SaE5gkQJVKs41ucsCPeXNbjigsNEMmMcyqyufqV7GHtkdNTAoXoP3Q/y48qeOkDhGQIDlWsuxq7dzO9E/p" +
            "ivev3xJTySE7wT5QYc/mGQSsWGXRA53LGEHFG5ci8YQCxy/WGnC6tfPEmZ91vqUJ/ACc4utvY9N7vGT7+Sr1p36DXYwtgEt0oh0Q" +
            "UiMI71Qru3ymm0J/7gVsNpMWX65n1Q0MSMO5HguFJVVe5frVqL+n+mfiNNaPxDIX56neDWCgX7mz/u9ycATsmkWqFIlrcxv7ai+m" +
            "APhDxpnLIzB809yXAowgn/Zvgik+EslZYumR3eNAO0u9kHWcXm2TTUgdUocTwW6vvNAoFvNdLFO+CcyF3zP0Yf0OhivCN62Yt/X3" +
            "VvE5Okxbgejt6pbriws9CIp0uAp/Ic7KsljkknYPzx/h8FrNAxXuSlejlMWeT6IHwOABcdjHgP8npY08pAUQNo55SZ1Q0X2EDNq7" +
            "JLYuRGR+ei0q2xgim7UeuqyrQjH5eCax5VyItNLURlShNTiu5gaDHD93ZXuwbFURlRljJfzZQWbI1xryUWloTsNHROJaJ3IC/r+M" +
            "ZGyW/ZNizE4Eowk9vJSNH/vHQXFAWWMpXGqve4LdtxgXaV4yNBPYtEsBqcj1rnxmMOy1tmiPOgpYLtMh8C2A2eawD/+9pY6kCK1R" +
            "TzHCRn7OEdZWyYdUygOgeOWhFG6ms4go8/hXSPlCFoYL0e82Q9LBqD6b8rvodDy5xjNJJtxzxRKdGuSSzW9569AGwNuKa9dMxA7L" +
            "K5C4L1sFJap2f5pTnl8Z9CRw6RB3zzsVdT9l959dsfzVDNqy8Tc5Nb7tiec4IB7fw4R6RR1VLACX42BNoquslZj6Ryoc6hvh4Lqn" +
            "UA1SfZGDIm3e1CP2gYXumZyLB2FKZ9AXyHhSgc9QV6sOokDEN0kJtuDfiKO7+dUoXgyGK/YnrsfURb30nTiAEET/MOnXDS6OtaBO" +
            "Uf71fqYFzGgSp+NHwf0ZZV9Gdw+lAkiLkro7kGpiispklfshXORCufgEdLPqNmA8iW6wrwdNsnqo885YbxEe3hUyNKlsWi+x24R9" +
            "pEtm5Z6Tqq0bQ3yCkQYqUz7hj+vF2Rgm97TcCrgzPzGNmp/oYUxnAdLYaySDh/AlC1ahvIWXe1QaLEH85ucd7ErRbYwtzQjC7X9p" +
            "y93GANYUw3XalOIcm786cu4gTzXAmfFjOdP6t1txFu92cxM9yZhVnHki8h9ZXSm+lnCsIwNpKymIL+fkkoVfNjM0SDVVYNcSWwHt" +
            "Kr8j0Fj1HOlzRpbDjFnNH7BxYg72yC2D8o28N08DPZ7llWNOq0KAs02Tog0CSdxS/kEosVz34MwXh1e1rcUltPF43iadGEcV/e7T" +
            "vn6BZ20gMayu2jJEm3TKC3ZheSS5POoIURrsyTl3AL37IgefuBYJxCyPt7aQHZnmcDjYXcLhqbulbrKLz0vHnO8npvhvO4JWagwK" +
            "mIp/6/CauqCk8/QFxvxFa8BkcnXbzuhQp5dDjg+jWtIEZfpokXzZHj7frwYZXiH5e1PietERwT8uhBPdyzCUiX1KG0DV49ZUqmbU" +
            "of8QFGyGOkyoco571x2ZkO7OCaERWIuJFvEM1YfyX/4vb9AGOXpRIGLJWSadMOnUDh53nA0tZOFEf6cV3MuxOn5X93lsiJcsJ3zW" +
            "kdtLUuJjGJ7AJIa8rp+F+Js9IWCt3bNJU7u9EyJM3nZrlHGjFyozarnvUOVpt7Vw9oMCaKRdtoHHyMwH7euawlul30iK85J9PL9K" +
            "R3RzbS7TBeph6OY45zJWABz/wQEL/bJeWvwpQ1QxRpW42L71wyWYPj81xI/SZXhOXI2ipjQSsB8ED9kIk1W0FPQb0eNmN6uW+Rns" +
            "Gs0DrDtNQsXPqK82yqoQ5ChA4LojCoJu8IRPZ3Wp2vqMQaBFK/uAxgWjG2YzQ7/+zSUt17zSI40PReJIfP3VzF66hgAwARgiaB0r" +
            "7jrDnPZZVigfc3VSmfUKQOiJtO89J3Gt9PcpzntLGW+SYLFswZin8U6+/OTP5UnsEA5wgwc/j1CXF4jGFYtC4Tmk4FUv5/LJabK5" +
            "Fgm4A1fHSpCudwKTgOl/2rP6qTV9+IdyCGedMoRT3Ful04wuOKqRR4GayyqWDYVPimrR+W4aRGTrNz7bEt8eWLVlMahRNo56VDR+" +
            "JLbeHPC9lE2b87B2eHT/rMimeWFfnoLFOwRcFG1B1qIhDOPq7dTZuwZrXataoKH75hFMEzzQwmMsn5Vit8DEr9jdykYgCybeUPxD" +
            "oA8AS+LOFYUqs171J7bzelW3r8dFF//s3CSfGmVvIjPRvHyDRpl2yK6s2DAmuz7oCXRje8s7dQIKUxjuLeXmkGspK4o2SjdXh100" +
            "MQPvKL1i1RBZHutxRCHSWvfPHbJzlMGOWy+B8I9gDPTKP5znl741TQGCsU+RYUypQKWVQYzZzOpSBmf4ag2hWNA83a0Ek37bHHlR" +
            "4HgbXCP7LIYR39MTwz1/SBlCyTKWi6hk1qPX4dRWhDhOqv0SFm6duhQLv/kgBbSSH5vGLo21X8Djq+RyOtqJzUnFuadssPptOYCe" +
            "7SWkmoh96VRoDgim8fYH8pi4osJmcHfE/kdp/lx66JdBSlH6G91Gn1W6WuV5KK2iV7fY4k2DVIsMA3V44eaBql7khPSuDmYgzERt" +
            "KQHKvrSU5zsL7g/CiM61ZesVjNS9xAaR8XIz3D06CQRLnWAjqKYvpBh8qXaPsVJO/LNFT2eyFBAIfxoN8Jb229ZrjbuKe3FwNiuc" +
            "wezDEgCV35gyLawcBWqO0FbR4PLIc9W2y5PjLm/1HQf9Amxd89olOJBkWe0/ofckffknqx7NuD77E+omTIaJz/ilo0mCmTXAPKDe" +
            "11Nf70eAWMfFFsmbQr9hsBG8d0ieISxuHzTTaBeHQJqnfkPSOVAKrypjklvpMTB0/4UiN7kZaWLZxnGNeNQempPtzQqiEluIihXy" +
            "D9aE8Vz9LGzTBTp5UiNhylolnjPq1w0ddJ8OLmfiR3ykFt/Isjl9VPR6b4uULyR/1ZLYSFHhYBudwyeFv62chvuYPiJjrt6wSlC4" +
            "vhAhT911aJdyoBQpMGm67FPmarS2c/WAAWunXrWCxMvPBO7omcFYptxLifCRfj+8SUR3cG4t0AbpYuvlO+QxVQMf/MICCP6xXVn/" +
            "KkBXMkWWu9u99sAmmz08NseM0WZ7TV+OoaU3EbMcBwzaC5BWtxf3GNLgZTSolfoa7xnOAK84TkHGzKusNcmpE+crQ+O5IAmBbfOH" +
            "TGR2qtn5j0KjRij4g8WfdpO+TpBuXd6S6mFIOEPgFSvTv1AvXvCEUR5LrG3CECiFDf6brjTBhs8KvWL3MNzu64JYiOiV6VX09rRP" +
            "OTryMceM1d2q5BSkvKvWN+Fk+e8Hc3EXqUaZXKNjDuz9sLrFQPsDMyDImhhwaIqlLGn4KoFs9VrKET2U39B/nCOPAbaYIRuor7kd" +
            "fWdHLdgpLnnX0beLNqJXRXv6MkFf5rIlb7N4ZhqWElYF5a07dDwfgGpS8RlEwE1r2v8mYNTLZUKxyc0idZHnW4kLPgh8Cbt3VEnt" +
            "Fp3Gl6DiHMwMAM5Z8yT8g8SnP46mwwShTNtyAuMPh37StSe42Y01EwZTnkp6NvEunrRnKbaxTehEpiLRr+9QBjluRV0fM8646mDN" +
            "EMFIITKjWxJ73mb2ohnWDzHryGhTRqi3GBOYQOMqjvRBBaEnG/+DuaCR6UPkrm10XN12jIRsLIJzHce6AqRfHuKSVQzQhtpviFZJ" +
            "4atUnE4VKL6J9/g489TST4q8yVc9YptCrYADeHVMS/2lmmR34My12AdpDSM//sARUjrsXtXZ12t8eQ6HqoHnND6NwmVhFsPtsEda" +
            "Y3GdsvzKpxoAAfsKrDeLassr7iQLmY8tOyDmMPIlkzxyBPp9WdyUCMap0yZ/F4XfNRxRvZfwCZCV9dsvfrN6n8QU+b+7z1hwlkrF" +
            "5SyOqDpFk5iDKMkPlE2HaIg3q/p/cIVlCjCfUYZZ3tGnqjM0U3iMNlYmfNy08h6Wv/vTGGxmRjXp2TzdEFocZ7c5x14GbxbUQyOg" +
            "4Q7v6NvWmU+y8Xp0/XbKrnukXWOAnC5hl521YMbC2q3I3yJEJAkEuV9pWKmjouT5ThM+EcDSRw1K4P9+zte4XAKEAzIgGqEHZBlB" +
            "Mfy9J8/VL9C+jyEI9+pCtos/7XMl9q8r9XnMH2rsKcE49J5UWx0qd3GbUEvnEu5yDAWBjT2VUooVF8QbSZBts2LDbqWaTPP+vM3m" +
            "AbrFVZJIdayRAOuC2H34sUCJO+Pipi1X8OVry7uwCxQxI9ZC/8Olo1HGkis1Ro4Pac3b3G9V7MINWl2sWTMTCR85tDBthSYeNhG/" +
            "oBRSi64iZuJuEgzHG/RrSABP2ZFx1OOy6WKZPSCHLbp0eLholi+T5QFWub3FA899CHxKf/2tzFPBpgrzew4+6idyZ0H50vpL07D3" +
            "iFCXdgavONVwt4QqWyTLp19hZLYZ2D9qJfApGuQ6yucC65Q3TDwVnuaqneGc/Cz2n5qGTk07wIKAIbVA2u+KefFcqESDFsl+u/Lt" +
            "Mt1jBQdzm87EiZh6F9coYJDeqaH4s0WNEJVDot/I0Ellvi6BGPVedftX6Aukq+DuvFRHd480sYwdWNH+HARsasx0CVws0JGiSkK4" +
            "071M4mAqjScTkrqjMdXpb19ud00HckSBVazzmTY5R3AcGj32mmUvh+bbgFJIHsKbmEahFCR2AP0P3gOu98ieIdGTi6CKJoN/YR/s" +
            "aFDgP/h456l65C2OVsuPOkCInaYG3dZ5ZtdsOKgl/8EYbfzvhhC13JXGWhKX6B1nCPJd6zyzNMq840FXxf4o7vWkRfli6iDlBb6W" +
            "AXUrC4RYUbR9sHE32gpexz5Z4RU7WxFL2bFzn9L7IvSc3xkXG5DDp8kWDjDx7apUazN7Ai65zU5jjIWCu7bUaQQyxDXPzpSJfiN8" +
            "U7+tDEPw+g3Yr6vAt7KlKU9kSa1qtQUv/LItKtZz3z25SjR0y52i9d7GhKhVI3H7Vota07qpOMCJ4EX9bTmCTZSqcFPzyN0zLIOI" +
            "A9t4sRVv2p46vIBkGCI7CnLYfzX278dG7Rcf97cZ6IZcIZk/xIV5Cc6XSx1B9BPN0nowzwfVjrMlEmxjo2hPSdQRJ1LMpvkA2TYb" +
            "mOPu19BmPgH/7HtXLkOc8pa4pGVbismhd8VOQkzw5+KVHDEafK+lFln++o1YdivcwfjqBilnUTyBm5pgkTesEPFQsHW/kAIUtqC7" +
            "fatpvgin6Z9h5sJHD5NdMki95IweRK6HyiYMa5ILDm5AtOUo4QRfj2IkIFTD6w3RXn5X9dNBPujj+FOydO82/BPzTNCBBAv+HnFL" +
            "5Cr9IqWq3NFITygD900tXQenz4ll7cSAqGMXHT1OkqJHpmshZxzMQrwlfRRtrzhY25p1lJOgreI0yYoBD4YNsdUA3yYY++dVGuzm" +
            "zhu9uaHWs6RZP19yf8IkEiPS2NmfgjVoRWq7qTx2MZuEBbWswyd5/3hJW2HafB9iOkqHxly0rlSrxfRac4yROc3wRJYIXo3UUI4C" +
            "t2QRl1K6Q4/lLyBmUQwK4CswnGmVCXd++vZG7inxbmy/YDLrFsgZuBXe4TeIhce2nXrBvi7pMw7X6nuQ+aMGg8o78kCYmd1WLIue" +
            "ELDAy3BvValc8Dq+t8npLoY2f6yuMdYr8qDVeNkISPchHl12B0XufgG6F87zKTlQuyoKQ8ZjWIAy++yWHVlw0F5Lr7ALAFvxtvxs" +
            "dcVEP7nnA6Gbibii37waBkeK+pRudJyaNAVr+VFMs1aEMA0UTZ7Id8JOkJJX0aQlT4N6kabg7+sgysy95XyC+G+t1LVaG5htYFNU" +
            "Sgn0Is1Gz8EfwBVxJzvY5iYs2pV5fdsOZHMWYbKf/5nS5AK/GRgS46j1Ql9pe6qFgRM1lzgjKP4vtHKTM9M89sRBEIyx3j7LPeok" +
            "ixxqZeLoj4gR7Y03ww9nx50ELaVJ16NoQFKO/d2rZodiDNyn4UbgWCVwAPy9jmZulP+RYM5MBqELP76Wjx35xUNzQlthK15orXmA" +
            "37UaFWtcMDYR2rZJA6vK96x+ZDLut7RqjTgIWizRI/Ivgtvksg39v6eMpgqvU00zwER8zBPUVMuFVsgBonrnoxZspLGKKvH6VUr7" +
            "QBSECdPtNEHQw6o8mfC56nY+u8QxSyTecccQnxjmkM9te+nSBMLZiGnVTsYMySmSui1ZByeodH2YUZxdG/YmcusSdc05F3c9Z/Wd" +
            "X7P+1w7YsPM1Oze874vlOiIc3cGGeEcfVy4CleFiT6Cprpea+EUoHugZ4+K4pVIPUH+TgSBv3NYh9IOH7JueiQVjSGUR1gm5k0AO" +
            "kZZqz2OBBfaIyHchHkliejgU6Z/NR+o35m8GFYR8NVz5QdGFPvEoFszvT3Rhj5A/NL9nxA2p02YihgA82KSeh7bOZMOJSlN7+lGr" +
            "o0sLpVQ64J0lg3g5xbVyK/eh/UivcW7GjHO7aTIPma7Q3x/U8/VorZvucBpFvGWKpyRfUmts2oK9Q1DH65L/IE4qBBjZ5zZ1Hct5" +
            "8v7wTFteKaCNpsATGarlQkYx5MqXYH1EVrqV2+2APScm3C2LEKxN7AzJAyy+qAocB8EX1QK0G1Uj3Vp++7Mv4Y70AVgwovgSO3aa" +
            "sNcut7LS/AhZlF244zPemJzof1exbeLCpgQisM8ZEgmiQ4Uexw3iAr0hcPX6D++AuhXbDNNUWy0gub7Z8ga83Kz2Vj54lBw1cVmS" +
            "5uzMv2NTtlea0JbtPbNN1IzlnF7JqSprhGViUVwTxTh78P53/EAk8S7X6QoWpOsdFz/qTEhQJ0JVqM6ug44z1ePSIykobnPEmbSb" +
            "SljNh8BqdfREXTLWiA6JuKqQK43uk8u7djetRV+lWjQFq4J9YMg8AbVn+a98JaF/80aV4GajS7J+FN7Rl6D9+xHawW2YZPiGjwsH" +
            "tx/YAJ+dTpHDGuc56EnkLxDGeXQ2R2yLME/fGML/JhuKYQhS93I7ygOxaWgsp916b+FBMTqBnrxAtRnTV14gAMdv35ZFR9g/whtJ" +
            "PJEw4aEeyPe0n+6sB5foU/4nGsDQuVLD46ovirFp2xIFf/SwmTm3okZZ4umyGF8VhZwsrdZQDupIcmBRSzZV8++uYxN9h511c93s" +
            "ghC4pVq/bdnk/aR3IZ4rp3l7vjhNzKZqk3hPCQYCySMlVAyVaxGGRD1cs/JxhIm6vaPgHcskryYo9in8mM7SMQ/PxTN8kJQy542a" +
            "/4hbdhZwOw3rVvDx+wpBHKu2gJJDbGj63H7RysEXxl2beto61R8tqPllWDfXItQDzWL1g4wLAWZh+ARk3irmji507cRMoD5Kgam7" +
            "ZxQ0Qo9ui+U1TghixHwBVCTYmapCSrDbtUTqaCKFLxuasqs53eFnV2Z/RQ96TIldpPuRPjFPeBQSNf6SbSeP7tOIWkAWypOQTqkc" +
            "LH4I9QfWC6b/wJYp2ZuDqIIui3dpF+RgWOg38HDvoXLsJYZew4cySICVrg7V3nFu32QwoC33yRBl9OeOGL3Unc5SGp/gFW8A+lXj" +
            "NLs8wrTrSV/N9iDm/axN8WriKO0Ntp4JfSMDjFBZvHW4eT/SAlbPNlHpHTNTGUPRuXuX2vMq/JTXER8TmMuvwR4GOPnlolxjO3MK" +
            "JrHFRmuEjYqzvtxhDDrMPcfGnIF2K3Rbt6UES/jyBdCno8i/uq0hR2xBHNsEtJ5NA5ybZ8JujAj7hcV6LBNEb3c1GeSSwErnOuti" +
            "CxiJcThR9EzciDP8JRvB4kJ5bIKdMjmyaskApN5rL4sNMdWpk4q7w2nOhEdedvdcpq5GBqhZN+2QKI51NMi4fyb6rPBFonxjy4F+" +
            "tmQ/ApSj3dIS2f74ZaCW430XSLFoh6opUl9mYdePsE5dyuaf8i1DJwkV1Oo7eBDGdP/z/UFWUyStgKvNHhSn6E9LPOnHmm1wSVu3" +
            "mNbgjTAqK9Eghh2hQOEBxA4hs6UHEQrMGtgPuRZYLtBXc/a+IuyD+QxVPa/1HzZ7l73aI7q/3/EFVJlQte4+05WR5XJavGDvz3rY" +
            "/mwTxc7Vfp9ZwhvRPt5h/awpJtMzXGbJB9APiIfx/GViBS7aYABwKoripEjA6a2FTjowEGO/j2qLRgxKMeFvkQhQOUCCFXX2t1i5" +
            "vo2AzxnkpywiqyCc+C3yCzXWyng3wcvjNpCUjPueiXQScl9S7wk/Dv/19LKvGEVoR5aEEVsctqkomIHuClTSVWR2TPdRMk8XZ6rr" +
            "cZmDeYbo2XdeobwU4N1puyVzoPl9oy+aSTy6f5duosgCDUt8ISfNBh2xRLgkWlPX22vDBNxDQZJNH8Y75TSVOPPMGqWo6puwV+yT" +
            "A8QeI/rHVr3Ujiuu5xbfbbW08HsBprM9ne3mXUIV6Rywev73ialuxnY/7O5xlmuy4JU4mUgIt2FeHTZHBa4+QfpXjrNpeRD7akoD" +
            "hiMYwHK7rNZdGTCQHgvv8EtAG7H2vCw1hQR/+adD4dvJ+OKf/FpGB8q61C403Np0RSu5EQzzFsRwTVQN3og3gg7Q0heR5GUPwzrR" +
            "5qCvq2CKjP2lPMK4L+2U9Rpb2C0gExQKSbRijQaPgV+AVTFne5imZmya1Tk9m04kM1Yh8t+/2ZKkQv9ZWFKj6LUCHyk76sXBU3XX" +
            "eGNovm/0MtNzk3y2hAFQzPGefot9qmTLXColoqjPyFGtzXeDTyeH3URt5QmX4ygAEs69nesmxyJMnOeh4Eb+g9amWhsowMgyWTfG" +
            "aOqgB62ZGDApu19j5dXk/ceN+M4L3yZ5E7yzzfqWkLd8EO+lDWxRCtjClEgREswrnq78ineFVIkkfUIUq1sZASoArAn165Vm4tpq" +
            "tXLybSPwbqcE3EEFsMoCFyyMV1zz7F3msiKvdUuS53ZlDJo/Vh9M0JgdYpftgnjXYbY5vkA2acvdT3SiZH8uz3PoYKpvjzQci/+h" +
            "gQ7S2z73Ovu9UIDUTbTTa5+x0ZvBUzv5FVhxqH4WVZOdkRpJLUOchLp7ZyDe4bnxiKQzR8TpBg8IMTxe4464Tr9FRB4D9Kn22TUn" +
            "hsl6cIdSJSFKPTgvo8Xuw3+4Z9f9LmD/+AShDe9rmOamGU9wJwwUVnqH8aMphFmIAWh76hJbMpcvv+tQn0Z4ooEhGg/h/lFa0Qmq" +
            "Y8e9CEzoblK2yvDp2KAKreckPRWUP8XNJWXLOlSO80vtFler2xxFmc+TJsEfAKjiHdUHXGH3wL6xcbqdmwbD9YAedCvSC+TJSjE8" +
            "BQK07NMtPqmF/JFOIERqdreJWBtzpReckJ4iNTBHzuPIrn13xIssKF+KpPkOEyo41Pu1g+5TSUiyQ+V+wiOCYqdtQtDGZHJpr3m7" +
            "bNp1O02zNBCV3UGP4JpvNl7MlnxVGPTeuUDZ3LySZjf6M9aNXbD28oYROd8DjKwkhqAyTZuQiyDBB5xFj2CAP6Pyd3iNbQI4l1mO" +
            "UdbZr6I7PFtwhD5eLnTUvPoWnrfz2xBkbk494dE01RhSFG+/Mc9WDmce3EsrqOkG5+DT3pFHuvlyfPV+wqZzrFVriJQmaZ+VvWjO" +
            "ytKlwNcqTCwBDLFXYVChq6rs8UYbNhnI2k8FQuj3dsbfsFQKjAs6KBKpD2wRSTn0tS/H3SfYtocpAP/iSr6DN+V7Lf6nI/1xxBdi" +
            "5CHJMPyWXFMVIn95k1hD7xrmegQNiYU1nVqCHR/ME0GYZbtqy2atkkT79rTF7gmyzV2aQH2kmQjjitB18LlIgTPr6q4lX/jtY8Oz" +
            "uAMcSrZD7yWhqNb2MZkpYLOxLsk07b/KZ8YXV+g+AUJpGFrxYR6lCNHsNiZPpDUVXNl8R58t5POJAkZvz0FUsK8UH0TuqeNzatpb" +
            "IKb4HL6Elqe9wKMFGViV5Ytxa4OFKxp05k5TrEmbLxILUoHXaN1Rj41Izrs6UJxljrn/8PQ/1dOi+mOd53Cyy6pFBIdyf0xLVRbr" +
            "PdJZ0N4A3wpuOCTH+TkzxYpmYsQRe2wJfq2A4IbN+x2gBgcN/LfqXUB2ZLWangwqiCc8N+Ewq22MLMwj6dteD5OuwSHUIvU7lAN1" +
            "ev33kJcO8pIo3BB42IIbMrpWyLx3X02R4sK0eZh9E8O4/l/5QTxpGeWkl393jeaIeddVH7gSJqePlgTg3FpqW0J4MkdxtGCZxqwD" +
            "DHJFKS8Iw69QGrLT7rVnfSv3rq1zlCERQzXIOus2m8L9qxTkpr6VvxO2SlQq2V1l1QrNTdKcT9EYu2P+ug91vaiTM+jjTFPiWQ2d" +
            "EMr0LVjJ2rMlgOmg828not0oUj3HaN4JhgH/idZ0YvDLHdvAkXDMV98V0DCLozRAHj6xbWSBSIVEAu8/a/ILbNQgDm4kfuyERqrn" +
            "zhfBqeosIi6l9pL8IzsFxNifYV4GTjcbjPh7Vrmwt46D4VwxB/EA+vuhvEsWSWaKmDl2xc847Zqe9YKHkBx6UXwBxhmpg1AegYZ6" +
            "33ORFeaY2GcxDllyaigE+Y/dV/on9n8WBZRsJUzpUcGVLuE4Btz/X2Rxn4AvJK931B25w3YylhAsyLSOl6bedNOZWkNr6kG7s1sb" +
            "tUQq8I01k2gp1aViO+ex7Vi/YX7WnGOreSIfib7Azw/E4+V4vYv+YApVrHWatzRPQnt8ypKtU0DX+4LvMF46FAjJ9yZlDdtp4u7g" +
            "XEtOObCdttADCbr1UlYh9NqHcG1URqqFy/2QLTc2zD2bALxd/BzZEzyuuBoMF9EHxRKkC0UzzUpu66M/8Z7kEUggsugCK2aKoMc+" +
            "p6LC7BhJhE2o8yPOiIz4b0ehffLSB6WDEW64s6gD4iS/ZqxDoxyA0VRbrk4hG7R6rXL1+oyBGB94U6cdfQ1X95/ZNb2U0PgzR01t" +
            "HsLyF/Y7cTdMnBLsdS1EPf9oCIvKJcTD8P2yZJnaUV/WXeGFUI92SKu3BUq8tp5L7enxhuP0CW8PIi+SdEJzgoiJz9JlOBU66/ls" +
            "JmHL1FXl/JN3Ka8oGQsxiixPMmoa15YM5P4E+5WkCiPcwWmdoBTGWA7dhADeUuc0QccC6hPftX9wNgFcWrB7YMw5xVknLqqmFr55" +
            "oT487zBiu0aYSehFjrFn2NWX5s0qke5+uWNeh7orwKnzVtOaa6IQyMmNBnzbzkDgkJsgP/kF8FyWEhtlRYIqmtMAAp16h14MedR1" +
            "pORbjbLx2qvpQtKtFrtiX4WV/BeGpu9qz/QsnldAOrH13Hzy5wMcp6z3XRpQwNlp6JMVS68NNyUUDnMQtqrrJlY4wtgwNpipx1X9" +
            "4B/6KJyhuOEyZNtu4jw++30IieMv1j0KTENHjGZgEUnQLlTDAXgZ9rc0wcz/+OalWI5h6mNts2y53YuXdEqKgHY51dF3osjfus0e" +
            "M1M1fkiuE7W0vk8EWe7zxdcGKS2/mTuUj4RSgxjeP59/kFpo7bwgHXKSZ5FGiCewxslORCMkvUEhm2+jy2sxqIEJ5XsPxOz+IlFx" +
            "B8orzqBwC02HIZnkscE9fE+nr1U+UKEPjcdgyv5/V07cOASCsoOaoOqfqWy4QR5029SqnfH30Bt3iMJqCzZtv6XzL3Z1q0z5yZvt" +
            "EOIz7kMaJXPMPH5mTWfLbpKM8gGFvQ3SFZUKRJcJwGO7JmLXrWVwS+swO5SLOoHVRcgSLPWAEQJr/VgxeCu3/3oF8IrlH7AG0V7Z" +
            "J1EOrLooE8UDGEmoFI8HzQjoU3vsmMbmabW8WZBdnNo357Mq07QM+Na2/KY0XJ5yPxbPGXEy9Pr2fS5KJPvj3RwAR7mG3pbvw1Qg" +
            "o45haG9WWzmE6d8p2CIjeWSTzpG+UkDhrh0X4DVCRi1aX0jEoomk5CP8TGa1+2RjnzqWdPADfT2C1Ou8l4/N4RxqOLIfwhOa8+Bx" +
            "icCpDLQkcMsE3eM5GrqBlHplysFKkjH4XCaT13P1yS1Ra3JDO5E2fL+mjg+kXla+/lChzxVo0HaNzDBAh94CVAi9WoSbM3mGTpzH" +
            "+mxbJSrqIQYAnVhuG4XvsEmQf1LRqqeemS93SLalMh5nCtW73/HtLBLDgOg+jAcLBbmuq9xVeFM15uxfELezxBE/YpWIsaNPYC4Y" +
            "dcjS0ynYfuVZuBn5PPbZS13/6fI04iD3Qe6g1iiviw5G2hR7AfStxVcN586Db0Ui20JHJwn9rGGoTRbGK21pHYqiRJgXN3/d+2kW" +
            "wMvQe5pcxx7UO9tk+KksI9Y2WWPMAtUKjYL0+WBnACvfZQV1L4/noU3F7KiASz81FWa6im+OQwlPNORqlA1VPEWHEHDzsl28u4iF" +
            "yhzhoiknriWZ/Sj3DjDTz30yxM7mM5WRif6bjHEXd1pX6gw6C/rw8beqHUBtQpOBFF4Zs6wtnYTrD1HXUGFzSfJUN0oSYq/udJyG" +
            "fIPt3HJbpLkR5dhsviB2pfx4piqfTDm/epJrp80HCE55JCLIAxi0Qb0hX1bS3m7GAdlGRJdIGsM+4DGQPfbJH6Ct7561UumWBsEb" +
            "Jv/CU7jRiy6r4hPaaLCx9X4Eo7Y4mOjjWEeXa54y+Hx1CyvsRPS9bmzzFOkwYhe6G8qKNePcn7TFhyy8w3jVDDHr+5J56MiBBKGa" +
            "QvA5LlTfm7ISnIltcsnCmTN0Pq63B4b9eyXBY1lLemAdftjEhUg4Vqy2Xlj2x6k7k45xlEbyz9aPXAq1AIxSUJUTZueNQbhTZCIt" +
            "KeIIDn8nvkA6rW8Wd5jZWq+ikZaIyzbgD4QNA90C17Pl+Rok5O4YV7u/GcymsdSjcF09WxAmwH3b2tAhajeAnau5aEdD0fdV+uHq" +
            "PO12sFHxEf40BoPSTnMc/An/KOZJ3qinICpNStMvT/UBzaUFX8bvZ4sVYaqCkEw/H2mkRaDOHmUjasx0CVws0JGiSkK4071M4mAq" +
            "jScTkrqjMdXpb19ud00HckSBVazzmTY5R3AcGj32mmUvh+bbgFJIHsKbmEahFCR2AP0P3gOu98ieIdGTi6CKJoN/YR/saFDgP/h4" +
            "56l65C2OVsuPOkCInaYG3dZ5ZtdsOKgl/8EYbfzvhhC13JXGWhKX6B1nCPJd6zyzNMq840FXxf4o7vWkRfli6iDlBb6WAXUrC4RY" +
            "UbR9sHE32gpexz5Z4RU7WxFL2bFzn9L7IvSc3xkXG5DDp8kWDjDx7apUazN7Ai65zU5jjIWCu7bUaQQyxDXPzpSJfiN8U7+tDEPw" +
            "+g3Yr6vAt7KlKU9kSY5JliYM35EOCfVQ/B6aaRdX6L6B1v3lp4t2AFLYdah58JmKG+Oqw2beThqhbreJU3DQ6/4QD6CrIPhbkjZM" +
            "+b0Zn6NHOwEYKVH7XBbVzORlzjQ81JQ6y6V/Aroc56ZaKu20aD5i1zDu8VkT7CT2rZAGMU9AgEtsavcyBHHvhdoj+hU4u8DN9PNF" +
            "HSLcz1h0DWC/0bWbh0Z4qeqCVOZtYW/TxMG2PxI5X4yGNXrd2a57VQj/4tvJJQpEch+iuLlDshSPM9Jzk1acsyE3lYOYXohKnSuE" +
            "yrxCxeFkLLB+EWuex689Z42k6QUvSLEoLU1jl8YLwid8rEEHA3fgyC7yfV2kBiCyzRsQC6BBhxzFD+AAvyNy9/gN7YK4F9kO0VZZ" +
            "LyK7vNvwBL7ervRUPHqWHjdzW5Dk7s69YVG0VZjSlO8/sU/WjueeXMurKGmGZ2BTXhHHOnny/HX+QibzLNXrCBSm6R8VPehOSlIl" +
            "QFeqzKyBjDHX4dAhKypsccabtplIWs+Fwmh39kZfMNSKDIu6qJIpj+yRybl0Na9HXadYNgepgH9iyj4Dt2X7rX4no33xRJfiZKFJ" +
            "sHwW3NOVov/5E9jDb5pm+oSNCQW1HdoCnZ9Mk8EY5TvqS+YtEsR7djRFbokyTd0awP0kGYhjClD1cDnIAbNrai6l33ht40MzOIOc" +
            "b5NmygCEjfPTFLwMRZaUC+wRyJrvQuMycs0bJGdMPX/URDuALfTJEwNqgRAwefxZYroIwdasJ2NK6mRxlYoxOmHLjMZWT/9+BYPd" +
            "OZuhs4KY5YYgPH2wwK5UTqagDj9Rw2t2iWy+Cjcud6TyTfh0qqht654fdblAq5za1dEa8PaH30a4wlWX7o9gIaJXWmlucDPOGPd8" +
            "9fsl+i9LHQHi3BwW4K9DR+E0XkksW4ilxaPo3jiFIyIo2ZLPeGVTQZC/uykPrQIZEsQVjkipCekGzP57KraL5ATxB9AesSZQX9jS" +
            "tbIr17cN+TVd/ac+F59z7ZlSemi0x+eRXL1YNuad25YwiPWg0CxtXra+RC9BsB6c1nHb725GX80pFZOjkoux+464falQD2XKxbuM" +
            "4ObBCmaZ03saJ3yutOI+Z2S6XejYivwB8yL/Ugs0Yt0tb3dcdtp/g53jEJSsHMMEhBtVhhjRcqo3c8a8dGFa+iEqhZorkMRU2QM9" +
            "5JEAE3rsSSBpOqbuaxThm/QOoRfAT8g2QB+9qzkC1BIJWLkFnhbcGflCav2J1/d4pK1IgUyNyyb2ojvCpR3px6fttyVNj2MuB94I" +
            "YCPl6+dsP1s16vLMDRFWqJfPh/7SRTGyn3B5fkdKKJX4zjjJMzJodYLfgK9DUfC/DAbxJFNXPEtOWdWzmLWBRpkpA9CeAQb6X/MR" +
            "lWYYWOexjtny6qiEeQ9d13qndv+WhRTspcxp0UEVrmG4hlx/3+TxHwCvpC/3VJ05Q/ayFpCsSDQOFyZe9FMZ2sPrasE7M9ubNcSq" +
            "cA21E+ipVSXiu2cxbdg/4f5WHOMr+aKfCT5AT49EY2X4PQt+4IrVLPUaN7TPwvv8ShIt08BXewJvsN66lIhJd6bljVvpYm5g3MvO" +
            "uTAdNlCDiTp10tahdFoH8O3UxioFS30Qrbe2TL0bgDzdfJxZk7wuOJqMl1GHRZIki8WzTcruayO/cR5kkcigMmiCq+YKIEe+JyJC" +
            "bJjJBM0oc6NOCAx478ch/XJS331bybZga3DbOvxnvnSbe8RYCYyDdpb5w2yidaotIlRZwMegi3/FpdWPL0cB7WVMCCDrn5W1xhoq" +
            "zy7jqe+URMo0rfWc5Sew0FMS/RwbKCVqvEECiYcOhTldiFeukHNv3ZJkbkaTNTEpXjss0bfX+vdKrJqrWlBRFwq94M3iMyG0/rkT" +
            "DI09JEuv8XfwwdPpUvSX6rLCD07UPCbcI0180vsEGbFFeMwegNYFXNgGij/smR/aMssHbaeo7tmEgmijuBThHYH/9nJ+zmaheebk" +
            "N+i6Y55AkTCdVmm/AA1PPhXySTamYbuGX2LzGHErjgtCs3rIEBFV3qQDFpg4SEP45xHtGLR++vONrWrCcjvo6nWSb7bkkTydTAyz" +
            "ZVoZMkMBqjpF/lOKt219FP9uTgeCJxzEdr+o0lkdNJQaD+v0T0QftfK4KDGBAHv9o0fl38385pv4XkIDzr7QKjDY3nBBL70VCPcS" +
            "wHRJUAnajDOGCtTWE5XgYQvHPtXipKuvZI6I+aE4xrwr6ZDxHl/cKSQXEA5NsGaJAouFW4RRNWN/nKJiaJ7RPTmfSiA3UiX227vd" +
            "lqBG+11cVqfssQYbLT/uwcVXcdN8Z2y6a/A213eXeLKABVTI9Zp6j3muYM9YLiGmrMvMVanJc4dLI4PZQGnhDZPnLAQWyrmZ7yLD" +
            "JkiY46WBJ5/it8c7ekmhqVM4VqcJi8FmzPh5UUjaPgKEtIWcpuyZr2q+Rxhy3dKsm/fx1h1xjsRsDTBruaP1KXBzrUr/z53rFuQ1" +
            "6EUcI3XKOnhgS2HNaJSK9AeDuwvUE5MMQpEPxmW9IGTRq2N2Te02PZKNPIfTQ84UKvOGFwRt+143fi2x+XwD9ozjGbYA11jfIVcI" +
            "qrwuFcMFHk+uEokByw7uVX3qnsDgb7O6X5Zbmtwx4bUs1bIK/tCw+qAyWph0ORDJH3c08vzweyhMIv3l2xoGQb+A2JDpxVImpYhn" +
            "bmlQXT+C79kv3iQlf2KVyJe4VEbnqBsR5jNEQCtcWU7CpI+i5CP8TGa1+2RjnzqWdPADfT2C1Ou8l4/N4RxqOLIfwhOa8+BxicCp" +
            "DLQkcMsE3eM5GrqBlHplysFKkjH4XCaT13P1yS1Ra3JDO5E2fL+mjg+kXla+/lChzxVo0HaNzDBAh94CVAi9WoSbM3mGTpzH+mxb" +
            "JSrqIQYAnVhuG4XvsEmQf1LRqqeemS93SLalMh5nCtW73/HtLBLDgOg+jAcLBbmuq9xVeFM15uxfELezxBE/YpWIsaNPYC4YdcjS" +
            "0ynYfuVZuBn5PPbZS13/6fI04iD3Qe6g1iiviw5G2hR7AfStxVcN586Db0Ui20JHJwn9rGGoTRbGK21pHYqiRJgXN3F7NifFqGiX" +
            "Uo1i3Lq4zCQyryr8HWB3b98vYRYeRwz6ykToV7QbFF/22gGRPqdK4TOi525Bo7vTUQPr+Mgwiw7bCaZngNWaTzuV5Jt0GODeK4jz" +
            "g6ohWRWWpVuFdVi9VDnx8oR/PT+eIl4jQ5NJICUX+zypdsEETQr/ZVA1xk7jOJIFy8cH1ylrXA1W3SaCn7xwwrfD9cBCkCxavukG" +
            "AnqxgVWYzdj+RhJz7H4ZtUzEKMm5EIdqzwhtRfRsD0g37+55LZSK+TGwjpxp/UB8Ghyy5eIT5oysttZyZGPQ6lN9ia4AH6vtNBGg" +
            "hguP0jqZoUvU97/wZi7Ondld0a2zeKROskfrIaWs0vI1nS1kt7UqzTDpu85jwhNT7DoFRm0cXvVlGqEM1egyIkugMRFY3XhDmyng" +
            "940GQmvLRVC0qxAbQOqt53du3l8kovwYuoCSo7nEpwEdXJHhj3Vvh4EvHnDiSleoTZ8rFg9WhdNs2VWLiUzKvz5UmGGKvfv08DvR" +
            "16b+Z5njdLbPrkEAg3Z7SE9REu851l3U2gTbDmo8IMP9PTfBjmJmwBV/aA16qYTkgsn/GaQCAwn4s+5ZRHJgsZ6aCC6MIzgz5TSv" +
            "aYgoyCft31oLl6rFJdAm8T+QB3F++fOUkwr2lizYFHzchh82vlLMuHNbSZXmxrB9nHkXx7z6LYszThtrl9blDQX/lPoLpSdtymBU" +
            "1f3kdpKuKBgpMApANQPGEuu03nF+ADdbXXqx3SJowKGcxxUPWYXc3wHmU2MxR7pImUTpsI/ZZpbUzOfNYcQ4JlirLxeneL8/oO49" +
            "o2rJEYzIfQfP2uFBmpE+IZArf+9iuIZfKruowVfym9KBHVXQr1ogT7UarHv0c437pAYQgrlvqbLjAr4lrWeiQvnRRjJsTMMfFvM6" +
            "9zZwnU0ZgHkeplJ8HFYMnvY02JW8ZbPbmF5QXNeE4I5RSXe2qu0TLHQ8RWn+igkky8LF/PGTLkN1g3KIidPOOWQ7FPjqSwS3vUqf" +
            "6OyH8PXibggjDq/4WajGrPzmOJwpLqCaNxkzpN5ns8D6e9bEtyM2ClZQngH1vSy6hGST15sX+efuMuTDVUqn4Vt+zOrFQXCY69M6" +
            "9v2Iv4kIimba9BBMozBI2HKBT02NY50WIRxHbJfVyINiWvMgzUKFDycmvgJFpX3L+9IfkocMtDlYNKb/U44GwmHJuWvgXxPv3M8R" +
            "Ej8e90ORLeyfygXQ33HRrlI+lKqxXeN2izwHTrVAGi+Mf6kEu3POuHc11HUUaAlpA9lvauV4tmAqVyU9ZZVcKw1UsEYxO2184o/d" +
            "IscYlijy8G6G6HkkrekLmfFJG7KheoJEwQ6AHaJR/hVekLzbS+10qwAzkbclWoyHnDfWEItSmHeXKLTlYG+aehUvgE6ZRsHOuLUs" +
            "K0xnkylJOWPDq+0BiaDkzAdzeVkq9sYjwg9FA3ioJthBGXAJy1w8v/4R8PfEyYZQre5la+Jp1bFku0J8n4MxfoiCqn/Z3cWy18A9" +
            "WzsWG6ZAdke2vL375lEMIQ7fzVgSVf/gYdHIp0MdmxwtPwW+GHsGXi7jojjQyjDPoZA+F+j1XamUIPJsOumwNOpm0wB18zbeJ+uB" +
            "S0QCNWhuhE9U+A3xbRManpIiik2VCgjbBFaPcqx93HG6hVPs4aPS+R6l2kqNV2qzjh/0ncdi565fliT8/bkySO/6dNSkrxQLtUm8" +
            "ENpeVykJzmbWn0xO0TbLEkA1mDnoqBfB/r2W56UOnuFa9y4TydmwW8rqoyaDuGDSGwx2/bmQML6rT1Dr4LsRVhyMlSWk31kH40F7" +
            "aVhCP1z65qdqGnSOlHx61OWLGbGsU7Zk0O30rX4olyKucHK3MUTFr2OacUYADwvAKixdBZxiGI9NNFW6+3iNgLO0qukUwi2mLyH/" +
            "IPWRx9s4BsbMOnWZnTvuhJP2gVJ/H3kyBOJf+fjyA0gVor+Jm0plYfPVd9jDyB7PVJJz0zPcFiSh8GxRPt4r3QrEa/yKhQIIb2jx" +
            "DW3XI++HJ33kzUWpN0OIoLJuHT1LhmeC7DxHAUxiz/V7fMlts6n5k/0MrfoFA19jduKRgy6vleYyi/FmZ7uyrELOgsYx0e956KBU" +
            "y4a+zSUUkL+ZKw608h8AlrEdZfYZRaGPM99d3OrdqKNvnYDCORJJdEPINtgYGtQnjSjwEFfrc3Ja0BeYdaYPN9ZT2waq82ENbOFZ" +
            "0sdKh66eoktqR0SaibpGCrU+7Jw0l//Bawf7hCSKhVCfyrl4xBZR/CrZek8V4BtSad4jtgjkPzqMVjxcPUEggWAi7Zsm7hPlAVh+" +
            "CcAwaHACfzXjLbDTO6WnfcNNkneI2rcpOG5klBHXL/TnThykzF68+HEsvVX+IbgejunFC0CrBPdI1VtnoH/P5TZ45+AcuRX3c4D+" +
            "vgFXaD8UDE5in+m7MZxBkBlwY/IKQyqPN6fzSIdeYLqZOQIX+eZJQskRsnvfpRBU8HZKrtLo8cC4ErX/PCUNjCfd1T190yJMlutT" +
            "9Q5Ps8MEXYHXiz7ZBxiw+gXNH0R579imqWmihYMe2+2YBmwzyhP80VIpJB0arPTLNSaxneSJVjhccm6vkUADa70PhIiGOi0oX9b7" +
            "0LZlb9yTNDBHkrzhFgsyIMzjrZv2S1FQqlv9Zto7mnq/dVrI3nxqcbdho3TCbSNVqywIjcVZl/iCdy5G1I5kTQDsxqFYwcSkin4v" +
            "4ivOlUWo7uqeCSHHG5S0mjgejPMlLjWef7ki+zHePoEdTMnGM9O8hinnMO9oZxEchYLlzjqA4JDKagJEqCAJTWWu2tDwg19vimum" +
            "7KrRAY9x6LDZoGL1lRZXuFlebWAv+QRHzMJLwHwYzRLr1TYqmNchKwPWcHRsG35plPKSv7IP6d/uHxUUUk/4pYindmTxu/xWSch4" +
            "YQ7qtDK1hJasF7HSr/eHSguReWOZZgg5l75BXPQAPYlbxZNAGZ1Dz3qp3Fqfd45CKOLtq5zBxy3m/VGkWMS6szc7iyPkPKOhcq3/" +
            "JtsF1HXYEyz6RUgKe1C3DHPjJP7DGie2XTRuy04H9j+NVVQQm+FGU919DQa9ojEUrugFGoyrnKTXPw6KpYMry/Vj8rpO0X2hqLZY" +
            "1JjcNLWP/CiR63wfGUV5bPiLmamz44nnFrfgVnjV72Fm03f7Q8jdUJ20hEnBHLDpexd2yg2Cb7wVLcwy6gpN8WloQNIswgIAzj2X" +
            "h5rYIwhTblnFR8bwx7K5dQd/7ANfu5UpOpt6OPeBPPQlIJZMJkYnWwFIc8Q5rBL+S+Yww2BVD/qfSoXQo2LeDOXbcR3hnj6QXBCv" +
            "JPaGLo24UXBdXoCToBFasR7tUs9BT+Q7ogSU89++1kSm4ms2p44LzTXu/VQGbZLArTMidH7JIb+9Z9lXiHJqGGUv+TeqCf8bQmQT" +
            "2iotizNOG2uX1uUNBf+U+gulJ23KYFTV/eR2kq4oGCkwCkA1A8YS67TecX4AN1tderHdImjAoZzHFQ9ZhdzfAeZTYzFHukiZROmw" +
            "j9lmltTM581hxDgmWKsvF6d4vz+g7j2jaskRjMh9B8/a4UGakT4hkCt/72K4hl8qu6jBV/Kb0oEdVdCvWiBPtRqse/RzjfukBhCC" +
            "uW+psuMCviWtZ6JC+dFGMmxMwx8W8zr3NnCdTRmAeR6mUnwcVgye9jTYlbxls9uYXlBc14TgjlFJd7aq7RMsdDxFaf6KCSTLwsX8" +
            "8ZMuQ3WDcoiJ0845ZDsU+OpLBLe9Sp/o7Ifw9eJuCCMO+j3iUnir5Xp9gSSIau4dYyOcyvWiiZHT/wJ0JqwB3A2E7f5vl963Eqo6" +
            "btUaw/0nBKSfimR71N9UjC/mQjiNyW3r1zNPdWxdJY8oYqG4kBG6QEig4E6/0Qt2zmiT0i5emcAcShajRJqFLWeYUILZ5HJFOzT0" +
            "Pxgeg0ZwBZvxrleOYUzPtLmAhzFpVqi7LAB5FMulwe/zMgzdnvYgkhkVG6ewtcJLZk0r+PJBDqmt2g8hfIuWr71RfjAGa9bMzTfG" +
            "YPtHpgfnIujHVUPh9+wq/D7pX/C+yDaxlRBYxAplH+qz20kT+dCdcVs8xVxZORfjsn+2UwjYNXN3A5S8WoYJKQa+mI3YFcHxhAz1" +
            "WT6sM1JIjyrHUPmJaK93CE8stAUtaZdHh4tF0njfwmadFk0cKwKAtYP3gjD8OkJGqf4abNBRdK3rX0DuyeHZepLPS8bgjm4msP+3" +
            "lAvkOPPtkR2Z3fBxucrUbTmuXFo8AL0p3M727MymU6Kl8j0TqpAjJDKWH1Rb9BeoBIqhCud+0UGatpP74wEup+JzTstwiLirQxHX" +
            "KOiFZ3Y7MWSM+PqcIs0SLzcgXbxq73K6TAdeViFvn95/fT/EsrF5ZWAJ0wNjHmINRIE26Xy7V6MOhnUQJb9KD9qVwCfmSZueoFg0" +
            "26TVe1UZYerDs8hrFP0YNcUb5dY2yj+TWd3UqopN5VUcz81StUiRw7YbumsrlEJ9PhVkJo0dYtl0rZBKWjPYSWkgpQA741GYj/V+" +
            "OhOzPSjM02hjOJLVnw8Wpidc2oRgwvjq28G833llJOmZ9w0X//lXZgiaMi/QNedTbncu/asUoS3z8TSyx0Ys4BnyxYOMiEOpr96G" +
            "H+GbDM631jl4+w4DMDcpapdBriWsonyjdhJEWLuFRU+59hoeuG0HEHUC0fyc+rGHYdx6e3GAy5YhPAoYyebicFb0W0BLnUzXEfBQ" +
            "sF+VpyJz79K9XaheiUfofwkGgYvs63KO7lSgbASk/mdOxiq0wAsjMe2evsgF5AFvv8SCKY83Sh9vk9LhCQH7kP4PoSNpzmRQ0fng" +
            "cpaqLBwtNA5EMQfCFu+w2nV6BDNfWX612SZsxKWYwxELXYHY2wXiV2c1Q75MnUDttIvdYpLQyOPJZcA8IlyvKxOjfLs7pOo5p27N" +
            "FYjMeQPL3uVFnpU6JZQve+tmvIJbLr+sxVP2n9aFGVHUq14kS7EeqH/wd4n/oAIUhr1rrbbnBrohqWOmRv3VQjZoSMcbEvc+8zJ0" +
            "mUkdhH0aolZ4GFIImvIw3JG4YbffnFpUWNOA5IpVTXOyrukXKHA4QW36jg0gz8bB+PWXKkdxh3aMjdfKPWA/EPzuTwCzuU6b7OiD" +
            "9PHmagwnCgHGGamDUB6Bhnrfc5EV5pjYZzEOWXJqKAT5j91X+if2fxYFlGwlTOlRwZUu4TgG3P9fZHGfgC8kr3fUHbnDdjKWECzI" +
            "tI6Xpt5005laQ2vqQbuzWxu1RCrwjTWTaCnVpWI757HtWL9hftacY6t5Ih+JvsDPD8Tj5Xi9i/5gClWsdZq3NE9Ce3zKkq1TQNf7" +
            "gu8wXjoUCMn3JmUN22ni7uBcS045sJ220AMJuvVSViH02odwbVRGqoXL/ZAtNzbMPZsAvF38HNkTPK64GgwX0QfFEqQLRTPNSm7r" +
            "oz/xnuQRSCCy6AIrZoqgxz6nosLsGEmETajzI86IjPhvR6F98tL8XnjqlUNIU/gZ30SdV7hY53sqr6BVtdrgT4FWiQ4Bd3rj5IOo" +
            "XOaG9qwMZCLORm8rA8i8tpblOQnsDcCKzLdn6ReO1r/GBJPzcDHePzgLBkmfYiGqpC2mGn6rdI2zUEz+sUdNZbAWEgp9GA/ylPTZ" +
            "1GmPuYh5c3I0KZ7D7sEQApfdmjAvrh4HaIzSVNPi8Mpx17TJkeEsbfcfBf8Abl/x2Cc6kmZb7z2j9SZ/+yWpHM+6PPkR6CROhIvN" +
            "+qehS4CbN8I+otzVUV3tRYJaxccUy5lAvWOyE751SpwjLmwdNtFqFYVCmKV8QdA7UgitKGGQWeszMnb9hyA1uxtrYNvEol6rB81J" +
            "QD4e2XHBiFtZxiHcBVcijy7/vwDW6aqB8LIZifZN4DkE3s6nTN39tDGUr3fFDBth6q6HJ6m8WEf896wGQQubgjKzyE4Q9FZsfk9V" +
            "KEvt8bB9DWOZg2ttw/KcDqa7RKFzx/rjumk/gDW5Z2WgJlPSuHSNZlEXGBzXPTtKEot1D5haI0Kt7G+al6Sjvf4D1TqxODboN+KG" +
            "0MwvEdHbLWKOiiz5k4ThlkVoCG4lE/VI7u/lFF8CtaiejF1yduTCYM/U3wnYQ4VkxCTLATO253tGKck8yh3TfOudkhUfeH/mGnrA" +
            "NPiQMGrz2lK+IFSft6V5CipckXCV+ytQFg+pEWw5SbX0xy8n3bbYKYcFT+hCdvffxlSwjAo6CxIoYhch5DDJlvxTXCIVeX9Yk/8A" +
            "SuKDvuU3LXun/v0jxHFBE2WYartmy5Kt+0S09u7F70PmGgR6iQ01hVqdHYLMH4FI6zOu6l8l7fjDY7izHAOyCV3NQJqkfQiZiuN1" +
            "0Lnwoz938o14Am2XOI5Z1lGv2YYkMqCbTYuQwSCcB49FgGDb82QQTm7hPTTRGNUUUr9vO6JbPIRwXj50LrzUFvq3nkeR+bp8cn71" +
            "psKsc2tVlIjPMQ5WHmdL3KgrBung597TsQxhV6FQqqvx7BtGGTbayGkmlZ9ovcrOpdLXwEwqASyrbLMDKfq0KyzQddk7v0wycs2b" +
            "pPPYwIKuUyV3/VCNXNW8rz7Gj+ZD+2s/hEuSrHZV9c7bNSqFjgXdfrcTadyYPLqGYh4kPQx03nkz8OnBQOsRGfGxH+6AWiefOcKD" +
            "fw/IkU0bR/IVy9R8NskB04i1IxRqZaVuSU/SFyFUyqD/Bt8wHZ7l6NHWYDgH+ep9UShFmvSQvqJjXYzPp3HDSERK9uHkkxo3HHqp" +
            "oxBf+PyLXnAt2sf+7AAvYVc6h52cZpcxqhb3VrZzuZYEErCmvXutb7gOoe+ZZ+DEQQmVWzROu+KKGEKogcwgCm2UDQhoRrLjLucC" +
            "WYlkIiZSxe0L11h4iSsNn+A2PSaNbKox6CLNLZIOX9rVIMCvlTr0I/x7dAIPlpH23SmT84PZeRFXuzMaXna9ycPjkEx8mXi1/7nC" +
            "Epxi+6PKs3HmhgVEq0pNfnM86hdU39FY028L3gH4xiU5i8QyOBDFY2d/CG16h+GBrKEc+sz9DAYHQVzrtpu0ZXfiqO9FWttrch35" +
            "pyGml4W/BKLBvOSUWRiCanCKdRsqhK1ST+cTLppI1oBTCo5Q3Gm6z0mMZJ1RO/H+uI/S1D717kK3S9epoCQomDD3L7CyYb7sNcgW" +
            "x2bLAD/pVlsZaEOkH2DwN+3QCTSlTid92F0U5SyeRkcDiPJVQM5uHhWusdsn0n60MDlHZ6AIuPEiIL9YpXwuW/ZXhsZ5r5DT+InL" +
            "YPCPNJlAfae33jWkhM1I7dYOvHViGJPX/l7QxSE+hY7Vfzhy4vtLyrE3aY0vFQc2LFEylIjJBHQa4PoSFLqL5Xffwj3YCr6DmsMQ" +
            "RvlMwB4c2V8qq8EN9B8obmFlrkRCM2vyDHbhI1o71JUW4+7d2sSHeqxDyEFPkU6b/6m1VmioolQb9/NVgOr9mO88EXEXXGqMMZeW" +
            "nG0me8zR5/UkCw+duxm2raZwoTr8Hb1dsnhKz54CP1CwRbNkqgWS5OtsZgEGn2MDuU2B6UkTiqMrx1kt5s7cAHNTJegJ7IJSKW+P" +
            "KZHsuck1dEevp102WKkHhc9owvZ3X0bUMAyKuouSqOKXoWSwSRZ809yilfn/2BN/gMpiAz5lt637J359o0TxwZPlGOo75ksSLXvE" +
            "NHZuRW/DZpqE+gmNtQXaHZ0CTJ8ByGuzLmrfpW14Q+M4M5yDMondTcAaJP2IGQpj9VA5cCO/93IN+ILtF7gO2VbRL1kGpLIgG80L" +
            "EEGgHIcPxQDgW3PkkM7uYb20UZhVlNI/77si27wE8N6+9K48VJZ6Nx7HEXk6/PL+dSZCLPPr1RQIT7GO1p7ny1woq4ZpYGdeUzGM" +
            "4dch0CorcWybxpm2WkjpphUf6D1KTiVSV0DMqoGsVZJN/dcEStXSLosnxUGyzIwzZVoNJj58UK3biQOuc6IrQlHAOHEYvQWVwXq1" +
            "bFKIqwswJcvUe3D7I4BJ7ZciZsJEeJzg2sPyiiCHzQ4XP74V7+cPT+EQfqTZYcc8fYHxNm+z5bkM6zUqgsg3/y12S93qlJtbkLex" +
            "LOnfqjReAfghzuNgGxYvKJ7G+QcUg6/Wu2QKbkBcnaNyMVmPPba6tAgfGm3kyeKEV13uoQYCdaCO0yQ5ABL+0Z+pxHljYphpz1To" +
            "CahIjUdo+uxOWEOFU5FG8F8RZ5keOr/3a6XKsEUcdOa8Vn8y3vSTavP2lrhMHdAZ/Kd3mtzYrDsT9SmmhieFozFOmJOII8IEn0aM" +
            "Y4M8oPF0e45uATuUWo1S1dqsoTg/WHOHPV0td9e/+RWdtPDYE2dtTT7i0jfWG1EXbLwyzFUNZB3fSCir6gXk49DdkkS5+nF/9n3B" +
            "pXCvVmiLlyVqnJa+a83J0abD1ClPLwIPslRiU6Koqe/yRRg1GsvZTAZB6/R1xdyzVwmPCDkrEaoMbxJKOve2LMTeJNu1hCoD/OFJ" +
            "vYA05ngu/aQg/nLHFGHnIsoz/5VfUBYhfHqQW0DsGeV5Bw6KhjaeWYEeHM8QQptmuGnIZa6RR/j1t8btCrHOXplDfqeaC+CJ03bz" +
            "ukuCMOjprSZc++5gwLC7AB/XK95yuDw1S2usBLT9LiyzVKlwIlf6W4rKdaOc3/SFx2z8gziVTHGru9I5qIjBROHaArB5bhSf2/JS" +
            "3MktMomC2XM0fu73R8a9O2WBIxkLOiBdPpiExQh4Fuz2Hhi2h+l7084x1Aayj5bPHEr1QMwSENVTJqfNAfgTJGJtaaJITj9n/gB6" +
            "7S9WN9iZGu/i0dbIi3agT8RNQ51Cl/OluVpkpK5YF/v/WYzm8ZTjMB19G1BmgD2bmpBhKnfA3ev5KAcDkbcVuqGqfK028BGxUb50" +
            "RsOSDjNcvEm/aKYJnujnYGoNCpNvD7VBjeVFH4avJ8tVIerC0Ax/XynkBeCOXiVjzGrSr/qKdjcE7OQedRvqRMaMK4G1NBwFl3NP" +
            "yfnI0euh1OIn8wpVP5Cf4da6vJtQPMOJIUB9JvTuuGQ9PuAHsoLQplupeKUIUW44h3c1LQYsgCXZx7lKzvZGmV7eQQ/cQoso8G0p" +
            "nOYuOwCge3DfwHHKng6DWWe+y1pJILYTejNg/LQxTrvBrlT7TZoVkmwaRefxY1iOSFMC41/ETIZDoxgwp9ONrSL+9xLbFteRfKz4" +
            "YZj/R7Od/bftfxfVOXRdhFI6eb+xvTZlAW+wqJZXSwzyzZXdpIgfa+jFKiMkHRByz6KUYpNpaDIv2IXa9RkLquVWXKt+CQ1mERQD" +
            "j+nC77VyrR035Ko1Ms5rxyWhUixs04W67cbenLBNO2njTpNCy6KxINiR+F3ldSGaVYyyaEvr0MUrNJuQG8NgqQ13woYipJh8ADoj" +
            "EmrAZy3u999e9Q8H768B8J5EOYEn3J1hEdaPUwVZ7AvVymIo1x/Nlqs9CnR7u3BXUcwJP0rUvuEYwS4DgPv2z8h+Jhnn9GNPNluE" +
            "6o6gvH1DktG5b91WWlTo//qNBCkCZLe9DkHm4pVAbjPE2eDyHjF/SSSZg4J4iS+0COlIqG2niBoMrrijZbNxphC/8Yd5/tpfF4tF" +
            "KlCl/JQGXLaf0j4Uc4oTFnZYrP0w+RxHl3o8OEzb8xXJRmYmhKIwT5mSiSLDBZ5HjWKCPaHwdXqPbwA6lVuMU9TbraA5Pllyhjxc" +
            "LHbWvvgUnLXx2RJmbEw/49M21xpQFm29M81UDGUc3kkpqusE5eLR3JNFuPtwfvd8wKRxrldpipYka52Xv2rMyNCnwtUoTi4DDrNV" +
            "Y1Kjqaju80QZNBvK2E0HQOr1dMTdslYIjgk4KhCrDW4TSzv2ty3F3yXatIUrAv3gSLyBNed5L/ylIf9zxhVg5iPLMv6UXlEXIH17" +
            "kVpB7RjkeAYPi4c3n1iAHx3OEUOaZ7loyWSvkEb59LbH7Auwz1+YQn+mmwrhiNJ38rtKgzHp6KwnXfrvYcGxugEemWWQPPZyewUl" +
            "4kr6s2Bi/RrnPmwZtBXEhDvt0pG6y4kiss122wI/5fWcd+bGjwqvlEz+NyBa0ZW8HJKHY3zHzJc9ejCguQmI83Urz21XRXRuE3DW" +
            "yotGNliiuFBW+MmnNZ2Af5pI/MHYgVIEuw6CXF6bHWjpg0+2XWosIyfsBgBxKbBONKNhGHmW11ShrJ+YhsU47gGKAw3TDNm96/cU" +
            "KurgFlm1sRfCqL/arX5TM1UeKM5z1dTeL2Q5jpOlt2ZJTd/5W/Tv5DLjeL5f/x/wOgiN3EB9EvIH8SboR9CmqS4kQ0TdIUH7D8Or" +
            "C1HI4WmFG2+kjJ5CMRFnqkuuwBBrLcps1Kn8jHAxAuriGHMd7ELAii2HszIaA5F1Sc//ztftp9LkIfUMUzmWmefQvLqdVjrFjydG" +
            "eyDy6L5iOzjmAbSE1qBdr36jDldoPoFxMysAKoYj38G/TMjwQJ9Y2EcJ2kSNLvZrL5rgKD0Gpn122cZ3zJgIhV9huM1cTyawFXw1" +
            "ZvqyN0i9x6hS/UucE5RqHEPh92VeiE5VBOVZwkqARaUeNqHVi6sk+PEU3RDRl3qq/mee+UG1m/ux63kR0z9yW4JUPH+5t7swYwdp" +
            "tq6QUU0K9MuT26KOGW3uwywlIhsWdMmkkmSVb240Kd6D3PMfDazjUFqteA8LYBcSBYnvxOmfWIc3Hc6AHxjkQe0Pi3gGRvmvkMfs" +
            "9LaaZxFDyWS5aOGImwryu9J3z18LsH+mmEJhwfrvAR6xujHpSoMnXeisCI6yVioQCThA6k0HxN31dN8lLcWFK9q0bhOrDfa3Szv8" +
            "pXkvc8Yh/+BIAv0157yBFyBeUZFafXvmIxVg/pTLMusEKarR3OXiVAwzzd5JZRxxrsCkipZXabj7k0X3fHB+wtXQpy4DKE6dlyRr" +
            "zMi/akQZ7vPK2DQbVWMOs6moUqMFniLDYoJHjaIwJoSSiU+ZW4w6ldutU9TwdT2hbwB6j9a+LHactfgUPlmgOTxccobXGtM2bb1Q" +
            "FhJm8dk/42xMnz0bifYgKzCberwn/jTbO4QYSczDNta5gyziNeptYhQZgIfgyz+F5ZXPbwdBrSUMSGCr39X1hlpqj26j6a/UBIp0" +
            "7bXcpWfwkBNSvVxbaGUq/AFCycdOxXkdyBfu0DMvndIkLgbTdXFpHntskfeXurcK7NrrGhARV0r9oI2ic2H0vvlTTM19ZAvvsTew" +
            "gZOpErTXqvKCTw6UfGacYw08krtEWfEFOIxewJZFHJhGyn+s2V+acotHLeforpnEwijj+FShXcG/tjI+jibhOaakd6j6I94A0XDd" +
            "Fin/QE0PflWyCXbmIfvGHyKzWDFrzksC8zqIUFEVnuRDVth4CAO4p+cb7kKIDAV7W5w0hM0eHINkmUASZ8pruvpFk6zvxLX3XMyz" +
            "CKV8QZuL4gmYuPF00eoygEleJK/rwmLs+R0CubLpQwRO3sd39o0LVbETKTsKEG0OqLT1OEgm3MYuKIa32Uvj/gHkNoK/pv8sesVw" +
            "/CIg5WMWl/0xyCMUUl1Zknh+D1fOMErdH2YH6Kkq39Lh5vi7RpB/9H1zrXKnw5WJalSUnmgny89pvNbBpNMALU0rYFawDauqoFEa" +
            "R/Dt28kYNzOhhyWKkZpMnQbAIYFhjkR286I+A2yMeY9Yljmu2NdQWj06o18/hXG91XUvtp8X+2UR2vLgPE9vGdQ10L5uFVOnAbnE" +
            "keEdXG+Hj3UecIEvredA6t5fd278GCSikqO6gMq/iUyYYT5U+/SKvdHX8DtXqOJKKxZNn4XTD1ZVi2zZ6bvNMMITzmM6BVPsHF5G" +
            "bUfrTrKs0iGlnS3yNbUqZLcp4EObBkL3jUVQa8sQG7SrGqH1ZegyDNWgMSJL3XgRWAuX31ol0KrFP5Am8X75B3EujJoIM+UjOGmI" +
            "NK8n7SjIc1vMuObGSZWcebB9vPoXx5MK85Qs2PaW3IYUfL5SHzbvOVES1NrWXQ5qBNvD/TwgZ5mm/rbP43QAg65BSE92exmkyf8J" +
            "+AIDWUSz7rGecmDBjj03wBViZg16f2jkgqmEC8wTo4laFIuMcNV5mx/sktJtOwRTeGAiDvOF113wLfx1HA+eZi9G41vLnyTrMgzW" +
            "9VVue5WKJS6lfd4Xs8l8OJwaJsK+hJ2s1H7Zk1BJYeBLsblREb9OIPqHP5liI9+vaDHtu+dStWt03JZpoXMoFYO0ysUFzunvcreB" +
            "9GoAX6Z/kL0+RUhxdsCYp1lK3fGI5TpUMB4Cw/0sbwfRY+jk6lZBRDO6l7zaCQOw/1hcK/7QjXpnXkygj8H3mic9PMY3kQq2V/YW" +
            "0xk2pLIQBh3bDc8YrgFPOcdAZOGpNfuU7htCKrjiCCFsgKrNNK2oyOYSQ45HovkpxIKG8mVNq3f42OpIbvyDVV5F7g/JUotBrk7x" +
            "bTy5tkOjzPZZl0CfGBdhbPXylb5K8JDguhpyNNhQeT0V3qqggPMvH/ob1pzaoXH/AZjAqdASheVmJ8gpLh0QX4l0N7yyO7AMaL1i" +
            "m6VGWuinUVtzpgAEHGsOGeSC4s/Cf5mvnm9lZCI/iNX41wYUgcuMJjm4CBF+msRCxfTm3GfBot+H9zp74QkT6RZ4SefOMSyEcE35" +
            "K7XjMGntM78K2awq7wf+MliSndvssbddlo0h1Ci0ysNHS/tTlEzT0QLdj1ardaQFqGNcijU4egsgx3wDk1SOs2pXxi1EHrs+d4ZP" +
            "/SUkYOuRNiOtDX12zdIT7xq2fPjxj69owHA56uh3kG205pM+n04OsWdYGzBBA6g4R/xRiLVvfxb9bEwFgCUexnS9qtBbHzaWGA3p" +
            "9k1GHbfwuiozgwJ5/6FF593P/uSZ+lxAAcy80igy2txyQy2/Fwr1EMJ2S1IL2I4xhAjW1BGX4mMJxTzX4KaprWaMivujOsS+KeuS" +
            "8xxd3ismFRIMT7JkiwCJh1mGUzdhfZ6gYGqc0z87nUgiNVAn9Nm535SiRPlfXlSl7rMEGS897MPHVXPRfmVuuGnyNNV1lXqwggdW" +
            "yveYeI17rGLNWiwjpK7Jzlery3GFSSGB20Jr4w+R5S4GFMi7m+0gwSRKmuGnGL4Gey5eouPQODDKoc8+kBJY/1Vh4MjRQ6ebHS0c" +
            "BT91ADbzJ96B60RLNQJuaE+E6Bdd9ZSp8iA6bLDp6jTTZlYEco99rHHchbrsU6Ph+dL4VPENE22eGiKSTYoKldsIll/8JLn9SDL6" +
            "79R0r6QLFKUeStpXjbNqH46d9GLHrue0KGDlmm8VeoAvmU7BRrjOkTMlt4xanIfWN4sQmFKXd8zkcwdZefYqI8YPwgNFqHgstUwr" +
            "k2dJKWM5q8MB7aCJUIburWtlaeKx1btkfEKDn9gmGUEJcFzLvzwR/vfwycSmG3ZAtke9vOb7DFEOIc3ffjGCiH+q3dmyxcDXWz0W" +
            "O+Qj/ExmtftkY586lnTwA309gtTrvJePzeEcajiyH8ITmvPgcYnAqQy0JHDLBN3jORq6gZR6ZcrBSpIx+Fwmk9dz9cktUWtyQzuR" +
            "Nny/po4PpF5Wvv5Qoc8VaNB2jcwwQIfeAlQIvVqEmzN5hk6cx/psWyUq6iEGAJ1YbhuF77BJkH9S0aqnnpkvd0i2pTIeZwrVu9/x" +
            "7SwSw4DoPowHCwW5rqvcVXhTNebsXxC3s8QRP2KViLGjT2AuGHXI0tMp2H7lWbgZ+Tz22Utd/+nyNOIg90HuoNYor4sORtoUewH0" +
            "rcVXDefOg29FIttCRycJ/axhqE0WxittaR2KokSYFzeQMhSG+S8kP5R1syjxO9Q0ixdGw8w52baMI+065WJtGxaPiO/EMIrqmsBg" +
            "CE6iKgNHb6TQ2vqJVWWAYazmoNsLhXviutOqaP+fHF2yU1RnaiXzDk3GyEHKdhLHGOHfPCCS3SshCdx6fmYRdGOe+Ji1uAXj1eQV" +
            "Hx5YRfKvgq18bvux9lxDwnJrBOC+OL+OnKYdu9il/Y1AAZtzaZNsAjOdtEtW/go3g1HPmUoTl0nFcKPWUJV9hEgi6OehlsvNJ+z3" +
            "W65SzrC5PTGBKe42qat4p/Us0Q/ef9IZJvBPQgBxWr0Geeku9MkQLbxXPmTBRA38NYdfXhqR60xZ13cHDLeoI98qhkzIwb+fWPBA" +
            "CdrYR6BdhNajDq9+PoFXaCsAcTOYCHfMYbiFX08mzVx8NbAVLvZEjZrgay8Gpig92cZ9di2HwIoaA7MySc+Rddft/87UqcpscDH8" +
            "jOIYAursQnMdjyc6xSDyRntiO+i+AbQ45uQhp9JTOfUM59CWmZ1WvLrLkwr0jhnbosMsbe4bFiUiPH+CVLswubdptmMHUU2ukFBa" +
            "rOMPC614EgVgF8Tpie+kknTJb25kld6DNCkfDdzz92VD4U5VXohZwgTlRaVKgLI3ZvrHqEi9S5xS/WocE5Se+f5nm/tBtXkRsety" +
            "W9M/odUeNiT4i6vdEPEUeqrRl85o0K34iHQ1Bu7mHHcZ6EbEjimDtzYeB5VxTcv7ytPpo9bgJfEIVz2SnePUuL6ZUj7BiyNCfyT2" +
            "7LpmPzziBbCA0qRZq3qnClNsOoV1Ny8ELoIn28W7SMz0RJtc3EMN3kCJKvJvK57kLDkConly3cJzyJwMgVtlvMlYSyK0EXgxYv62" +
            "M0y5w6xW+U+YF5BuGEfl82FajEpRAOFdxk6EQaEaMqXRj68g/PUQ2RTVk36u+mOa/UWxn/+1730V1zt2X4ZQOHu9s780ZwNtsqqU" +
            "VUkO8M+X36aKHWnqxyghJh8ScM2glmCRa2owLdqH2PcbCajnVF6pfAsPZBMWAY3rwO0CxRqqgFMdgoV53HCSFuWb22QyDVpxaSsH" +
            "+ozeVPkk9XwVBpdvJk/qUsKWLeI7Bd/8XGdynIMsJ6x01x66wHUxlRMvy7eNlKXdd9CaWUBo6UK4sFgYtkcp8442kGsq1qZhOOSy" +
            "7lu8Yn3Vn2CoeiEcir3DzAzH4OZ7voj9YwlWr3aZtDdMQXh/yZGuUEPU+IHsM105FwvK9CVmDthq4e3jX0hNOrOetdMACrn2UVUi" +
            "99mEc25XRamGyP6TLjQ1zz6YA79e/x/aED+tuxkPFNIExhGnCEYwzklt6KA88p3nEksjsesBKGWJo8Q9pKHB7xtKh06r8CDNi4/7" +
            "bESifvHROpi+LFOFjpU+3xmCW5F+niG97Glmk3McJolHkE/Ix7G8JSJFbpogQDBqyqLkCICp7cUOenBQI//PKssGTApxoS/RSBB5" +
            "AMJVNbb3GPn+zcCPWaTnbGLrYNy4bbJLdZaKOHeBi6N20NTMu97JNFIyHxKvSX9Ov7W08u9YBSgH1sRRG1z26WjYwa5KFJIVJDYM" +
            "txFyD1cn6qsx2cM5xqiZNx7h/FSgnSn7ZTPguT3jb9oJfPo/1y7iiEJNCzxhZ41GXfEE+GQaE5ebK4NEnAMB0g1fhnuldNV4s4xa" +
            "5eiq2/AXrNNDhF5juocW/ZTOa+6nVp8t9fSwO0Hm833draYdAm2RZMgCho/x0Ra+DkeUlgnuE8qY7UDhMHDPGSZlTj991kY5gi/2" +
            "yxEBaIMSMnv+W2C4CsPUriVhSOhmc5eIMzhjyY7EVE39fAeB3zuZo7GAmueEIj5/ssKsVkykogw9U8FpdItuvAg1LHWm8E/6dqiq" +
            "b+mcHXe7Qqme2NfTGPL0hd1EusBXleyNYiOgVVhrbHIxzBr1fvf5J/gtSR8D4N4eFOKtQUXjNlxLLlmKp8eh6tw6hyEgKtuQzXpn" +
            "UUOSvbkrDa8AGxDGF4xKqwvrBM78eSi0ieYG8wXSHLMkUl3a0LewKdW1D/s3X/+lPBWdce+bUHhqtsXlk16/WjTkn9nIbtar/o5y" +
            "MwDo4BpxH+5AwogvhbEwGAGTd0vN/czV76XQ5iP3DlE7lJvl0r64n1Q4x40lRHki8Oq8YDk65AO2htSiX618oQxVajyDczEpAiiE" +
            "Id3DvU7K8kKdWtpFC9hGjyz0aS2Y4io/BKR/dNvEdc6aCoddY7rPXk0kshd+N2T4sDVKv8WqUP9JnhGWaB5B4/VnXIpMVwbnW8BI" +
            "gkenHDSj14mpJvrzFt8S05V4qPxlnPtDt5n5s+l7E9E9cFmAVj59u7W5MmEFa7SsklNPCPbJkdmgjBtv7MEuJyAZFHbLppBml21s" +
            "Nivcgd7xHQ+u4VJYr3oNCWIVEAeL7cbr803DHF21KymntuDq+QZUOfCHTr6da4/Wu22jPub+jPGQAGdL23CvNnnGW9WFziWKemnA" +
            "khqfWaF2/6IzKkLQMnUKqgRxT+WJN/ZKmAveEUTKFAc0LMXkyWISuhnIhDuwstKzz7G0AthjFahgrg/urPTBm27fcqRXrTiGapXc" +
            "51Ccx/rNEw5Mt5RaqQNGuFaWyy8BvZPreJdTJi3hUdNSZH3vg+LdVYgkxAkgEG/XXEll/fzUpn6e2SiBuVhemRb7+GwfDYuN0e28" +
            "BX/ooCEbaPXyR+PC7EF7c4IjdD0ndx2aHjEXCDBDq5GOGD+lgDp8zEAMSOk1PCJmLtpFv19h97ASNKbZDwQftFWTCNEb9BSrN2bj" +
            "7Bn5lqwDzRrFQk07Nq+oz+QQqsq64EAoboIKI2dPhPD62ql1RaBBjMaA+yulW8Ka84pI3788fZJzdEdKBdMubeboYepWMuc4wf8c" +
            "ALL9CwEp/FpeRjFUQ77YuJWYJcP1xDU/Pnhl0o+ijVxO25HWfGPiUkskwJ4Yn668hj2b+IXdrWAhu1NJs0wiE72Ua3beKhejce+5" +
            "ajO3aeVQg/ZwtV2kaALIx4G26+0HzNd7jnLukJkdEaEJzhaJi1iH1QzxL/5f8jkG0G9iIFF6nSZZyQ7U6TANnHceROFkLdwVp39+" +
            "OrHLbHn3Vycsl4gN8QSoYubvkbF23m4n9PZpjnOq+I0ggVAQr3lGBS5fHbYmWeJPlqtxYQjjclIbnjsA2GqjtM5FASiIBhP36FNY" +
            "A6nupDQtnRxn4b9b+cPR4PqH5EJeH9KizDYsxMJsXTOhCRTrDtxoVUwVxpAvmhbIyg+J/H0X2yLJ/ri3s3iSlOW9JNqgN/WM7QJD" +
            "wDU4CwwSUax6lR6XmUeYTSl/Y4C+fnSCzSElg1Y8K0456senwYq8WudBQEq78K0aBzEj8t3ZS23PYHtwpnfsKstri2SunBlI1OmG" +
            "ZpNlsnzTRDI9urDX0Em11W+bVz+fxVx1/RGP+zAYCtalhfM+3zpUhP+5ets6eLfBfLRlYNYMZgZnG0EIM4R57FK+C6ZwgyAVT7rf" +
            "CsWQ4yKeTKWbMV2h3n7QHFDvZLbGbs34ETAdHsDT4FEa8V6tEo8BD6R74kTUs5/+lgTmoit2585LjXWuvRRGLdKA7XNiND6JYf/9" +
            "J5kXyDIqWCVvuXfqSb9bAiRTmmpxVO6oRVrM69zkl39OyuXDa4u1I7L6DpE94ej2GJTYnHT1z7xo0as8X1kFOSy4y9np86PJp1b3" +
            "oBY4la8hJpM3uwOInRDd9MQJgVzwqTtXNopNwi/8VW2McqpKDbEpKACSbIJCQI5918famGNIEy4ZhQeGsIfy+TVHP6xDH/vVaVOU" +
            "S/vRAkzT1CiNIcNHtMqKNWNcCyA4elar3Y8FqHWkLURXxj53HrsDk8d8s2pUjq0NNiPN0n12/SWGT+uRJGDEQn6a5tzF9IwmgcsI" +
            "ETm4E+nhCUnnFnii32fBOnuH9zBpteO/Cu0zLITOMfkrcE3b7JKdXZaxtyrv2awyWAf+J8jlZh0QKS6YwP8BEoWp0L1iDGhGWpul" +
            "dDdfiTuwvLIOGRxr4s/kglFb6KcABHOmiNUiPwYU+NeZr8J/ZWSeb8lS7g+uTotBbvzqSF5Fg1WXQPZZF2GfGDy58W2jzLZDGnLg" +
            "ulB5NNjylWz18JC+ShvWH/qhcZza3qo9FfMvoIBjwed1CtzXzGeGQNsCyCfHeOS1MD/KKkV/0B7JFpGe6OV8exw3w3kZaTOT+71R" +
            "2fC0nFcjKQl6ppZzkl8VUyj4dogRSSBZmwxs765BoKeUmdYA/b41O7I5heE06xIsz9NhLtjS+i+JjZXih5BtC2tGS/YQJhfm7O2r" +
            "tgFccV6PnQhCBa+wMYGY9xNNy0x9b1XuSCtWDn6z8miAmmCf8cBuR7ilDfnEcKI8arngZLo2g1Alo2aOd7vRGxRSZTg+1B8EqF2h" +
            "PUNKzsJy2h3FWliLVAbfIvwtjCHq1QO8sfOCqU71ihrdBzrj3k+kzZcyt/4PxnSsreliGL+qJIT0/0RbnLlgJpKNIwQsFLdfAoYL" +
            "LUOj630yelnGKfU+IFzQVBA9vHQHGaD0Y5GX8c1w5BEDOyEBa55vaD/w3mdd7un/W8tzVUAV2Aw8ScE4lPNh/p+FQucKnTREpWK6" +
            "xYLhecjgpFqKSkaIH7USD6tQ24DR5s9NeE46T/0x94+LZDPXoR0TsrDyCX98tKitxB7OrtOvwIlM+ySxdppuw0u43ehyh8IXWA3q" +
            "K4RWU22V+RZpGLaY1KwnDn4Fptkw1fgI1igb0pmWOdplyUdsxyqzHIxXe142Lszjai++gwa9RXVmjtwa5SVIqrv2/KlBNTdR7wDf" +
            "4vrtkHGnIr93gcqTm+yiUqEHv8KX5xtaaYGJcxh2hymr4Ubs2FlxaPoeIqSUpbyGzLmPSp5nOFL98oy719H2PVGu5EwtEEuZg9UJ" +
            "UFONat/vvcs2xBXIZTwDVeoaWEBrQe1ItKrUJ6ObK/QzsyxisS/mRZ0ARPGLQ1ZtzRYdsq0cp/Nj7jQK06Y3JE3bfhdeDZHZXCPW" +
            "rMM5liD3eP8BdyiKnA414yU+b44yqSHrLs51Xcq+4MBPk5p/tnu6/BHBlQz1kire8JDagBJ6uFQZMOk/VxTS3NBbCGwC3cX7OiZh" +
            "n6D4sMnlcgaFqEdOSXB9H6LP+Q/+BAVfQrXot5h0ZseIOzHGE2RgC3x5buKEr4Io7zCAqnk3qK9T9lq4PM+x8U4YJ3BbQwEt0Kb0" +
            "ftMO31Y/LL1FDGXAeOi8B8gRL/XWdk1YtqkGDYZe/TSQ6l8bvzkF4Z2nvo/3Xfqwc2pCw2iSmnIynG0D2aQcukEA/IxLEs6YxHGW" +
            "SFf/tUqCUAs2oJfp5ibtysxRlKLXSSN8hVyznh1ma1JV47uEemn+0qvGGXcTPSHg3g9MJPJAy8fJdWJnEJm0n/kqIJPce38I3fOu" +
            "WUR9b4Os4tS5BB4f5RSyKZV01TXwOhWHkTMlPvgu7DuNImwa5GNHwooW2LfNOGEJm8ErAk+jie4XjovrxTFgrWSB2grnoaXRRm6I" +
            "VNv7yBq1dJPGiVwohveIZwvzzTib4JC5MkoGhbZIlmZLrkcq4uGXbC4sjTFNMFCAWjM2BOgvumXSF14Z7HZDJtVd8GJoJTTWu3uE" +
            "QZ5xz6mr3zchvDnvDnNkfMw8cgUNVB/p2Vf7RKcIB0zlyRKCLbRZ8iCx9H1SsKjAQhD469sjmB39aj6Hmeoio52Peu5TbwkPofbx" +
            "APWfv6XFYXdww/lAbpq9Ewy4/icCs5UYnMEpirJYx+Ss43U93Y7KTsK+oGu3K4EW2NQUxDp4Tx5FzjWRjK9j0aTQ5tNRgz9JrfoV" +
            "EWmikkaL3svtVQFg/20Kpl/XO9qqA5R53Bt+Vud/HFsk/PAM+VWfGxJsTIsjk9oJC5RzjlcFcN18re1ShLv406LgS9ukH7JrVoyc" +
            "9R6Pr+Zjxv0ll15JM7j81XX77goVrqX+VBNZydBg4ZocQqYEPiwdB3oZv6PiL18xy9E5P5Ggzlz06RbzIZWoseg7bdJn6zU38nQB" +
            "gOom3zQDRUpOhW9pGEDZJ13KCHEQ/749yMX28e+sUYdo42pkumWw1IKefUODiX8w3Nh+q8HWs8QXOlo8d0GnGry9t0YNUOf6zN4P" +
            "ICS2kDKdho1bihHXNpZ2mVNh5LUpFHubbphPgS65z8BHTSottEgokmaqwmI4oYgA7HIGzeX3K1h4DsMix6l5AkSPKZHsuck1dEev" +
            "p102WKkHhc9owvZ3X0bUMAyKuouSqOKXoWSwSRZ809yilfn/2BN/gMpiAz5lt637J359o0TxwZPlGOo75ksSLXvENHZuRW/DZpqE" +
            "+gmNtQXaHZ0CTJ8ByGuzLmrfpW14Q+M4M5yDMondTcAaJP2IGQpj9VA5cCO/93IN+ILtF7gO2VbRL1kGpLIgG80LEEGgHIcPxQDg" +
            "W3PkkM7uYb20UZhVlNI/77si27wE8N6+9K48VJZ6Nx7HEXk6/PL+dSZCLPPr1RQIT7GO1p7ny1woq4ZpYGdeUzGM4dch0CorcWyb" +
            "xpm2WkjpphUf6D1KTiVSV0DMqoGspyUQJlInlVmf5+MMW7/Jdcwy4iIu4HfdemfDOLPouY7tKo9i9VwszQrSreqJEaCIoxs9KH2w" +
            "ZFQhqVD8mwmW91NJaQP2BwBXmLYPNYaBlzNV1BxvccicC/n/maUYjHlrK8uDFVoSMa5BnVZINLg8ePTRCE765UtsRHzfN2ruY0WK" +
            "koX4Gc9K1x/povvzhMo6co1NIMLTnpTBKV1fOYdotzZeRqSLAkfW627VLR0O5rS68f5Rsg2hLwSvQtt05D8T8LzET2YWbc6xWL2Q" +
            "YL5Ac6p/MGWCQ+w+OwX9kX4BcN6o4SSTTNke8garI9C1gBrve9rYmmEXFNzAxax2psa7x37c+mgXwcrReptdxh/VOtpl+agtItc3" +
            "WGLNA9QLjIP1+GFmASreZAR0Lo7moEzE7amBSj40FGe7i26PQghONeVrlQxUPUSGEXHys1y9uomEyx3goygmrySY/Cn2DzHSznwz" +
            "xc/nMpSQiP+ajXAWdltW6w07Cvvx8LarHEFsQ5KAFV8Ysq0snIXqDlDWUWBySPNVNksTY67vdZ2HfYLs3XNapbgQ5NltvyF3pP15" +
            "pyueTTi+e5NqpswGCU94JSPJAhm1QLwgXlfT32/HANhHRZZJG8I/4TCRPPfIHqGs7p+0U+iXB8AaJ/7DUrnQii+q4xLbabGw9H8F" +
            "orc5meniWUZUqF3xO7+2yOgvhzd+ra8w1yrzodR52AlJ9iAfXHcGRO9/ALsWz/IoOFG6KwtCx2JZgTP67ZccWHHRX0qusQoBWvC3" +
            "/W10xEU+uOYCoJqIuaPevRsHRov7lW91nZs1BGr4UE2yV4UxDBVMn8l2w0+Rk1bQpSROgnuQp+Hu6iHLzbzkfYP5bqzVtFsamWxh" +
            "UlVLCPUjzEfOwB7BFHAmOtnnJy3blHh82g9lchdgs57+mNPlA74YGRPiqfRDXmh6q4SAEjSWOSIp/y61c5Iy0j33xUARjbDfP8o8" +
            "6yWKHWtk4+mOiRDsjDbCDmbGnAUspEjWomlBU4/83KpnhmMN3abg"
        )
        private const val B64_TABLE_S3 = (
            "3aoooMW0nOjNt97iH+9zvnL1ASJQqEqa8oRpKTx5Z+OzVuQsVSZaALZgqZiDxNB82ZB42yWW7klh+tYUDvhBzgk3UxKTPbEE94I1" +
            "n7DpDxurx6Z+d9Jj0dO4jjgMQNTg/iErMBan1by9619l/EwuZAYHXjsvujl92IjzWBUjhq50yghmQ6LI2tdGGeXGywP2kcw+LYzP" +
            "cXpiyVkRGsNFdY+el9xUTW5EgZmluXATNCSVBR1tf1uUrD+tuzFR30+ha4C/khjspEJor8Hn7XvhEFzCJ4UKh4szXfudsur0bwuK" +
            "jf1HIAINF/BLtSo2TlLmald2iR4ySDqjHJvAbPH5/9PNLEjcepW6oC0UrOV7ogBcyjfGiE/A5ss/ZYOnTLWY1kvY3juE57wVOR1v" +
            "cE2uUWkRwXVs1w2SJQcwKqqtYNrkPVJi7kU2fuirXVbrtgoZ7OHRJGHwwj6FZP3v7VNBL/h2hmiKGBacfFiLsyKySjo0VwMTvqae" +
            "gmpzY0m5qPuwZyvH85/0H6n1UPZE4IxZgc6XPCil0LgSGrQjlhAuNXQEMomhr/9/1J0IWh4gIRx5a9tDCcyaQniAMZvyBtkXDF4b" +
            "xECj1Q5Oj3e9bdJVBSbIOJlUkOrF+ZPiz7uN+ocP3ynpZt1GM/GxAm7Jt/78X+OkW/dHkb+OAXInfXGUC8O4LX87BQQ5XCEXrISK" +
            "2lrxpRS+1yP8MilO/mYs6b9nXdB102HFqXykQg7i1rrROow/kQazNQsQUeuyGQ2A9Z03lCdL7JLb2Xr6DMxD+GMW1CRXAlhUsS7m" +
            "xoF+0mK0mquqUphI93AgA3s+4WWG8CtrtsfqnqjfoirtHbxxtc/g3DAcOEpVaIt08279+x6hwpkAIhUPj4hF/0w05FBJ8ii3hQgx" +
            "icBehyX26Alt+V+wn+4aQKaCaZC9ee8S461q5cNZfa6WB5dvH91To02vPTO5T1ZGbJyN3pURciY2m4O7p82OeHPOky88wRh3R8tg" +
            "E1ugQdjKyHZkCsnE9AFE1ecbPeWE6JIgkTR7zfuQo5cDT1EQdEpH8n7Q3HbBtFhMqvN4HURFPnr5bBuwy5vtxWBWc2hivf+W5FUm" +
            "HKj+J20Pv2FCtjHZCesTairHsaAkOn/ja+meq9/3hqGd9I79MKxcmDvTmgqt1WZXlbkijQK7TW+nFfBDGWUW2+oj9T+Th8DGZIEf" +
            "cMjESfHeuB5ILLep0fzDKAHnr1ukguwrU6I4rso1FCl5C3Fdg9hf4Ly6si8Evs7JVE5BY2n2CLOlEQ11bn2P0jkyjM9SGoohNgaA" +
            "WSVLiTeZi+EAploFlLVAiIUuXkbW79cYPHL47nziDJwSn9TdzActDhf65trCZ3dQMx/YtpCaDJZnHPfI5W+b0zUqjOrFnYMYfCu1" +
            "UPJ98PxEhzzCXUE5JZH9+oowV3V6YNRr7Lcbho6IHSAB/mlFP02gMW6Ssbx0gQO9fxE01b+tFb4uZm20MgLmu0la+7gGDfbu0s4H" +
            "ZENT+OngqyM6GTNI2sxGJqg41uJyahoILOPbgPVC6MeeeGx+QCRl5ErGc6TP+U97N6OX3LDRCQClFKbKnCgSiztZE4lWXEdh0KLL" +
            "r/+EL2JU8dlxcClMWM1OCrrAqZVomATJqt1f17LD65+F8x5eSw4QlAWCdlUn3z3twRfe7/SzpwvEIZNbIlEtdxaNoWN5jza5rucP" +
            "rFLhmT7bgONcub8ssTbJKhcIel5y9WqwCxKmdg69B8rNTVdgQt3yHbsvS6q0Z8UcgstzSseBpyjvoVCtO//SK8DkAlis+3F/7Q/h" +
            "EZ9dLdVF1Ow/G+X5wdl0ZDBT15zP3i4EFA0ZUSKJBTVag35t0YwxOsyPWaWXBkO2hotIJjSKiJoD4rMYmMjG7lVjHntGR3k9b/of" +
            "Jf2rbiS8DGtwvmGV/FbnzniT+JSgTADmPuuHI5E3knXft8JPW/CpE1JJd/FE032WVCG6AY5OuDibmdCuCWXW6dj2IJA8w4SkbPMW" +
            "GkAVZilpssQno3w5QWIytQraEOieoo33M/5fr2jgnercqIX0pGZK0X7xSL5ryCBp+V4mlSgZ0AbMYHQznFTmA7DqluWZ2TRCU9fJ" +
            "jJKxRcIq+hjgUm4HfQ7DX68QmBptWCwEdehDOGgeNpOli+63ts2JCp/V71sN1J78TICbkU4MZRemiD4IY1Bk8LzOFncbYdNixy+F" +
            "Mkerv1kAouOHubQBjSOBCx2PEf9v4d2ttSUcJOvPCRUpMZSEo8BsJy4/9N795KHpedLF9XOqnY58IcrBfzxVqfZnRrN7dta4esRq" +
            "eBLzcCusE09JQdw5xufaiviCrpoF+0BW4v6G9009Oqe9spACLUvtu99EWjWXcuyDOze6V3Ef2KBRy10iDzDb8hRcqAXjq1/V+Mcs" +
            "V6Y8qqCG6C90zMBNwmCFG0wos6312rwaUEpFZwC6ys2hFQlxbfIMt30PdVnOMRAtuL62K4fcW+Sdj+UEIU+NM7FEjIGiXgGQPTaI" +
            "y2p5i9YyAoRdVh6OJQMpChOb0NnIY3NUN/7i3sbr0xw4KlpC0uYImBZ2/Op4Q/Z61FUUcE5cSK732HLFsJYklTA54YDsp5MHS3/J" +
            "/5T7kuBRd2xmuSNpC7siGKz6On79aHwZQEHpwWRSH7TPn6/b84Lnb+2a+TSoWKWZ8IrdDe8XZUayNaQgPntuLsO1Rx1hEmujEfQ7" +
            "l4PE3+4n8Q6p0WKcP9eeiQa/SVORvSaG80TuwZh+anhGImPiTMB1osn/SX0xpZHattcPBqMSoMyaLhSNPV8Vj1BaQWfWpM2p+YIp" +
            "ZFL333d2L0pey0gMvMavk26eAs+s21nRtMXtmYP1GFhNCBaSA4RwUyHZO+vHEdjp8rWhDcInlV0kVytxEIunZX+JML+o4QmqVOef" +
            "OBnesJacCpBhGvHO42md1TMsiuzDm4Ueei2zVvR79vpCgTrEW0c/I5f7/Iw2UXN8ZtJt6rEdgIiOGyYH+G9DOUumN2iUt7pyhwW7" +
            "eRcy07mrE7goYGuyNATgvU9c/b4AC/Do1MgBYkVV/u/mrSU8HzVO3MpAIK4+0OR0bBwOKuXdIKjVopTgzbzW6sW/e7YX5wkqev1C" +
            "kligYSH6jG/rNHHsJLteUghdLqGQvmjYdIvMcNPRmOZBLZ7eHGnyScYG8FsaAT+5DJs1PZf/igcTuOGudqPPa9l/2oYw27Dc6ARI" +
            "Izj2Kd20Hq9XbbXjJmz0RFYzDg8xdSey+1DQgI6mHSsAbnzCwNJLqhHt304L/s7DNiWZxHlyhMdRGWrBTX0Sy5/Uh5ZmTFxFrbGJ" +
            "kTwseBsVZZ0NnKR3U7M5N6VHqVnXt5pjiKxKEOTJ72Cn6Rjlcy+NVMqDOwKPlbpV82cD4vz1T4KFBR8oCr0i+ENa7j5GfoFiX0Ay" +
            "FjqTyKsU8fdk+U/QCrGoHMy0B71wd/ft2vhhOlnmAwWWC4xzkK2ywOTIOx2SVRvqF4FFaJF6XrjiFmdIpwGV8RAO3X+mOHHJ8H1f" +
            "Q3tjzt6K6W0mdWSUvq63QcvFV7VbqyXnl2//blaFoeMfLbz5DDwx8pyOMDIguVij65gzv4/gOcTXazaLgHY1pZ9HEdSeBrbRygTb" +
            "L0bsXQmiInJ8VO/ZpMH8/cOH1UDPZQ149eFKE6no881L/mnHdMIpQi4a9rpchFE9mSuNKFNiTJoqhnk+HtZJrKD6r9ws7psAuzT0" +
            "AoIhI2oUs99sJBg3TYlE5RXSWidQZhI/TpPTCH6dGcaD+9iID7BgqlIIssLFWEJNb2X6BL+pHQF5xjkYJXUHfVGP1FPssLa+I93w" +
            "zyQN66NXqI7gJ1+uNKLKaI0TfMTIRf3StBJEILulk9jRwAshAhv26tbOa3tcPyJSStrj2xQwfvTicO4AkB4pR4U7lYftDKpWCZi5" +
            "TISJYnGD3jU+gMNeFoYtOgqMVX9kbrHzmuhZKhCk8ithA7N0EUhJMnb1YBe8x5fhyWxaXRx4Rkv+ctzQes24VECm/zHpiOSeLJ04" +
            "d8H3nK+bD0Njqxn8TxVpGtfmL/kzn4vMlDfflgah2WpbmbUugQ63Qe9n5ZKn0/uKrZH4gvE8oFBtTro91QXnH2Ymy72sKDZzYdsW" +
            "EZGLvJ4ptmzXznqq0uoV9svUpoKuB1w/gGVj8G0jDvccON6EcF179DN9jHHnuxnAXhevlhsBLsFn85d2aAtAEwLy2MjROSUdBai4" +
            "7I+B8QmZCDDjxyetozHTPc1DlProVlRG3z6FeUvan2paV6KxDVDt5hBTxY3+Vdnphl+3rGK9SSCKO8P5IXey+GDQwqeam6XhsyZv" +
            "xEQUGjKJv8+OlastmA+hqQNrHpOHLHU64jdb/03rThKkTyRIfJDceLAvysacybo1BCr8TOAfWORHRQxy1bkKSoj9Zt1SkmS0PEE2" +
            "AHRZKEJ+USvvIoNznb7uadYGzDT1tW4Y+3+g5WjGSv/yzKjpSxL04Ax5zmSMKZgqUDxdhfe7LxsoQ3XD7VwuRwXa0MsHt9WfRhCk" +
            "ntRBwob9/KXA7th9VSNzCKM+T2cTJlHTW+QUiEU2TCUZq1OxYYkO+tnHgpwYCX+S0q7doftIrR/XeD8rh02bUmPebRWyImuDIPUD" +
            "ujWaAS3v4xdfuZB7RGkWgBrrk1Q6HPF8cMinOdx+EQ+U8KYAZknb+fbscXYGvM21qR0LsE7R5cmzwZGsjXKXCgIEWOdgO7hZMyGP" +
            "MfOdPTD4DSy94h53NIqBajfF1uE4vo6ZMqLqr7aVv3RlbCeL6M/femJeQoSgb1du/uaWqiS0WsRWQMpQxUYCeXghRGpc+dGn94wn" +
            "adiqw4FeVE+DM1EbwpQgGgitHK7UuNkBcz+rn6zH8UfsQs57dkgsbc+WcGSI/UrgWumRNqbvB6Rxhz6xHoWpaypZJX/MKZtT/Luv" +
            "A8kf1ucv1zXlDYp+XUMGGJyN+xZWusvjl6LVV99gkAzBssihnWFNN0UVKAn2E46GgNxj5L9ffXJo9fKCOEkxLZmPNMpVdfj0TCO9" +
            "WPqVixB0IoTizWeT2z0U/8DtkgSebxfQvpgAJOvT6npiEi6gMN5A0sROKzIRO/Dh6KMPbEtb/ubaxvOwDgXus0FSZbw6Ch22Jm48" +
            "3belC7V3Gbm0fImoOWaaVURNBo6XtJ5bQ39jqsnu/k/fx7elgU525Xdh64sFlXuuENK8mXgSAA2cwz8cEdksSxbk91YVq6C4E4PL" +
            "wBmfr1BXJ5362NfNKpFv8OyUiDywjaxTxOiS4HnGQRq2KyMlsVplSMI2fpiydRs9N6E7yoYY/V/QXVHphyFHaDAutdFpjD72j/yA" +
            "2my6c0JZHgqmA0qiAf9MNJO7IAzO1CKbFAdw8nofbkYyF20EOMU1qWSoL9v4inKQQChes/Pmo705JPvx6sx9D2ZnMYW/Jpb0vtzd" +
            "hOH1YOOnAlIpgs/5XHTT7YnISedr3i1Y70VqM9XBcR18pK0IuQsJYlTi1poOOg=="
        )
        private const val B64_TABLE_S4 = (
            "W5wTNY8Z5BV0n2ZLGOy2UA+pRmkAHv+bNqhx03P+x3+/BN5BusISpnl+swn21OP56Fc0bwWYCw2jnn2CxurOvLIjEe0/MgL3PoCS" +
            "/Fa3Ljw9luWtN+6BsThl2co7eI6FbXVNUeeE0MBqeyhjuaCwmlnLxU8rpVW78WGZ6a+LWGB2A2vBHUTv+8P95qfJZ/BFTCfMerT4" +
            "FCAzX4pSJoMllx9Jkau4CJDa1QrE31PiSCF8LKwH1+FacvPyz6pO24nNQzkWKhvrSodeKVTcQDEcaHAG3Z2NyBeTAYbW9Vykbr6U" +
            "QmxdMHeIJKJH2BDSofSuDpXgIgz6OrVkLS+MYtG9GpE32PeegGEFqDbvTe1gWeHFAo2rEYd6i+oB+NWGcijOdsmq8ZsGlZM9AOMc" +
            "WHRQIiGaQN8kXIw45+Atl2hKfWejCHszqXAfL6b7R1Sl5hAbLL2Pc6GsnGmgHgxiyCmwosdVW9G1O8slb/8HdzEVxv7z69PPeRpO" +
            "XvTltv0nPi4E0rlS5Cpmir6twRTMuB27Ceid9V+D2nFlXWN4OVf5btvisjKZSX/E7G1sUTTQRRdTgdcPNSaWDkRLlFpBzXzWv+6Y" +
            "QwMTVokNnxhIa8I68CDdp4i0hXXUGcC3ykLer4L2kAt+vJJkpCv6s7ES/E8jhArc8sOu6Ra6PNlGjkw/ajDE6RD73zljl7qcE9Sa" +
            "a5YAXP4nufBIcfzmySaAFHCRj4Y88fZ2bFt5zlGLMCmdTTUN8hEsM0FlSeC72GeChBeKcx0PsbOhONlinqw9eI29sEVW6rcKAfe0" +
            "ImoZsj4OYbjsp/TlFT8vNt7C+uJPXwtoZhbufu/XBCDASkTWNNoqpChpckzKf+hGTuSM+XRgy5LdBdC8GKoMqfVDqMOvm3c7UEuF" +
            "Wq7HbdwkHsaQVR+HNyVAfXxCBlTBiCOj8/3VblhT26bR55O+z6WZtswIxWSUelkJjjHhK9MSUon/HJhHAp9XyC0hey5d0uPNG6sH" +
            "+L8DoKLrlTJe7a1vGoE6tXWDvLqyL4PYX+B5C3FdyjUUKaURDXVp9gizVE5BYwS+zslILLep8d64HnDIxEnGZIEfU6I4rqSC7CsB" +
            "569b0fzDKOIMnBJy+O5879cYPC5eRtZnd1Az+ubawgctDhef1N3MNgaAWVIaiiE5MozPbn2P0rVAiIWmWgWUmYvhACVLiTftxWBW" +
            "G7DLmz56+Wx4HURFJ20PvyYcqP7/luRVc2hivaOXA097zfuQkiCRND3lhOhYTKrz3HbBtEfyftBREHRKjQK7TVeVuSIKrdVmmDvT" +
            "mj+Th8Db6iP1QxllFm+nFfCgJDp/airHsdkJ6xNhQrYx/TCsXKGd9I6r3/eG42vpnotMw+VfyTTFpE+2m8g8ZoDfeZa50M4vS+Z4" +
            "oQOjLhevb9QOkWoSwnaprmPZJgQzKTiH5L/VSNvdc06tUhY6Hmxi88E97+LSJ+5QQiyGZ/7s7UY1fec+UWHotQka66heVb2lnYE3" +
            "VAAQuqv4s2lwYEqJGxWf+3WFayGxSTl/W4iwptO7Ec2UPysTLTZ3GbcglZz3HKpkKMTw449agvZT9UfPmUF7aNhACgXaFA+DMpjx" +
            "rPx81wcxiqIjIh96ngtZHZPpxvrLO5pXjvmEDJDhzLig1g1NXRjHQ9FWBiWMdL5uRJK8jeCnWPRylwjAAnEkft5FMPLcKupltP3/" +
            "XLIBbcpB5wgnTlCx1XjmP509sIkxFdJde8FXqls60SgFVqL4HqYZeiFL1kVD7dAzzIikgPLxSpAP9Ixc6Dcw/Ue4mq23c9ir43mg" +
            "z/92K5eEdTbAy/xtX6NxfEy5cM7cshj5YHIXhYsBZesb9b8v16fhxRYuIzsDH6nKno4kNWYt9+7+1AJpgjT6tlpufRHEHGjNa9k4" +
            "TSWPUwqhtY2zqOmHKb4LMmLiSZmvFDy9vIHkAJXHg1EH3+X2Rt6Um0SKkR2sBm8+SJPTw4ZZ3U/ImLsS6iDwDXdYZFWlBMkQZxqS" +
            "Dn9SJkDbrmxCtHT7KmNhwiyf81TaDCITfjnGauwJll6c77rgCybfNBD2rFh1U9wbVaRZz5Mx6HY/h74zKQbpT9u/XkBJ8z45uaOU" +
            "tgGeRP/mUoL6wj3e4/yOqoYvdBeoTUvYRbzSwH58bvcWrVFj8rdCcn+KmSV4xc44e+2l1n3xwa53I2g7Ktrw4PkRDTUtgJDEp6nZ" +
            "IbEgGMvvD4WLGfsV5Wvnpr2DBbAniYErQza7rwRdEsofc9dlw2Y6jGcMYFS49J+ESpVhCKIT69EJX5rQSPjqj7KzjcmbDkfsbDwy" +
            "GqGXnBRpHihccQBqVnkDxwqrW7WWxkH+LuQc3Z1GMNNXiM1QmAfi7rThkh0sAtRkyDdwzG9tJFr9kSJioNVO9Xq6TD07M64CWd5h" +
            "+Irw3Eu0lagkkIz06HeJMtXPwOKFP09Iya02KHBfOZ/xSUXIR+UAntIjuS8lA22qgGYu2lB9QqljjR2T83lv/W5Wmb2v38dX5vbR" +
            "sntnW0OGrI+WHlVcTbeHAdjTmwuguLMNTu/8DlM0wQkEJ9uEFRgKYIGkygi2bETh15oxShq/+3jt+ZzFxKbsjj6nnSl/fhdl1PLp" +
            "4zwiFoLO+kx6EROhELW8ZAVp2c0rcl33QDXGc/9R0JH1ywyDOszWFDijiyxU5xm6Uhu+EgZBWmuidMKY5JfuJpRxIaW7/uurRjBY" +
            "iGqS4MM3sHyxLd0gHHUPKl52B2LqaB9gpygOtCLfLk+kXXAj141rNJJ9UjslxKANk0roSMX8RIQ/5XqB+SmdQkWIMs3v2MLTbA9U" +
            "PqMwNpilRrn90fWHiRgq1gQJOcwFu6nHbYwVBwat3pYM1bqKA17i8QBDtb5WTnZq3L/r+1FAE1iCm4uhYvD+dBCeboDKWqLSlLBj" +
            "W004UPomf9TA+MbdnPJcy353HPdBj8MvGwhksWkduB6sJHKqkIMzq+HuMf/kaNlzGkcXlzzs2mFJyMn0kXXgsvZ4Ai0RINBxvGUS" +
            "b+d7CidTSz3mprbzLKg6ve3OZ59Vha95V2YLTLMfmXzjK+maz5U1rtsZN8EBjl8WFLdZ6oYhqgzjzKW7Wj6TDdR21lti2v45tpAq" +
            "vEGw0TrD7r1JE/VN8pHKoD2uqAY72CdjT2sZGqF75B9ntwPc2xasU3FGXJgzQAiSSyQUncB8b57dKyAXhrRImpenUpslN1nzEouZ" +
            "/G5g6o4A8B5UxDxMCi79xcjQ6PRCIXVlz96NxhwFFT/pgmnfEV2xhZb6L/eDJoAy06bOZLjhSl5mWEMCbMJV4NmJCaJyRP/XVldq" +
            "D+t+LGi67DQOHa01f3CvYXr2R+2E1aN4OChtsjakI3NQ+QHLG+acs4++Tu8i+4zxeeWUuc2rMEWHqV+fEMGIiinHdBi/MefJ+JXS" +
            "LYEH4n21dwRRC/PeJ8zoDlSgjask461coTdryRCOx39Gy9H+EbcjR6a4sQvGwUFbbE75ZrwHHqp6AjrFJhsEdlJ+14zvULWzIL1E" +
            "KjiGhJYP7lWpmwpPuoqHcmHdgD02wIMVXS6FCTlWj9uQw9IiCBgB6fXN1XhoPF9RIdlJ2OAzF/d9c+ED7R2TH15Fe/1I33F507vO" +
            "Q1f8peoy54svnTuewnSf9JisQAxnfLJtmfBa6xMp8adiKLAAEndKS3UxY/a/FJTEyuJZb2TskebQpIn4kq6B+z/yU6NNbj65BtYc" +
            "5CVlvsgrr3A1qGD/GhZMGWrl1PosnDDPiDSXldyiBWnamlgttg2CQrQLDQWYNG/oV868xup9gqOeEqa6wt5BvwTj+fbUswl5fv+b" +
            "AB5GaQ+px39z/nHTNqjkFY8ZEzVbnLZQGOxmS3SfVbsrpcVPWctYYK+LmenxYdDA54RNUW11sJq5oChjanuBsTfu5a09lo6FO3jZ" +
            "yjhlAvc/MhHtsiMuPFa3kvw+gFpy1+GsB3wsic1O28+q8/KQ2rgIkasfSUghU+LE39UKFCC0+Mx6TCcllyaDilIzX+/7HURrwXYD" +
            "8EXJZ+anw/06tQz64CIOlb0aYtEvjGQtiCQwd2xdlEL0rtKh2BCiRxeTjcjdnXAGbr5cpNb1AYZKhxvrFipDORxoQDFU3F4pEdZZ" +
            "f8VTrl8+1SwBUqb8GkXjDCNKVLXRfOI7mTm0jTX1TpQL8IhY7DM0+UO8nqmzoh1+JU/SQUfp1DfIjKCE9vhpW6d1eEi9dMrYthz9" +
            "ZHZ33K/nfaTL+3Ivk4BxMsTPJz8HG63OmoogMWIp8+r60BOBjwVh7x/xuyvTo+XBEio8SSGLVw6lsYm3rO2DLboPBm2GMP6yXmp5" +
            "FcAYbMlv3VUD2+HyQtqQn0COlRmoAms2ZuZNnasQOLm4heAEkcOHCXNcYFGhAM0UYx6WCntWIjpMl9fHgl3ZS8ycvxbuJPTeCCYX" +
            "ej3CbugNklqY677kRN+qaEawcP8uZ2XGKJv3UC+JZkkgPt+7FohR81Pe5197vDMVrznENVS/Rms4zJZwyHcUTyW4Ky2Dvl2i5sru" +
            "nJ8k/mGa4jKGWV6TKdb0w9kdtsWNF86hkRhF+eobWK6lkgMxzR8SItceoLLcdpcOHHnr5W8LhXWb0UG5yY+reEBNVW1xx6Tw4Epb" +
            "CEOZgJC6bAfsWpTYNAATf6pyBqMFt1YjS+E9ZM/b493Gh+lH0GVcDIwn98F6UtPS74pu+6ntP2mxi5gosPr1KuT/c8JoAVAm/b2t" +
            "6DezIab21XyETp5jGTYKO8tqp34JdPxgETxILrXAAizaGpVEDQ+sQvGdOrRiTH0QV6gEgmf4MPKB1I42G+IJLcuRZUhu4SZomWTy" +
            "rgzVSwK6gw4UO9Ry5oJjfXTOAwSEnqmLPKN5wttvv8f/AOPewbOXuxJJKpVwduV4ge/9Q0FTyiuQbF7Pin9PQrekGEX48wVG0Jjr" +
            "QMz8k0oeVQYX583dxCwwCBC9rfmalOQcjB0l9tIyuLYkxijYVtqbgL44jRq0vBZ+C4aSOWAv9yJO6lj+WwexWjFdaYXJorl3qFw1" +
            "ny7W7DRip+11xdeyj46w9KYzetFRAQ8nnKqhKVQjFWFMPVdrRD76N5ZmiKv7fMMT2SHgoHsN7mq18G2lOt/TidyvIBE/6Vn1Ck3x" +
            "UlAZZ8CsH1+d6HPIR4dxhYOLFrrhZtlAMkhk8wwtEJwoNExQzzGKbXd4Wj2H9/BxFY6QyOeBJ0nx/XD/XbgmapsBl5271RI43pZi" +
            "6MX6Eds1pStLwddF1u4hBRdnf+9eTmkKw9/j+z4UNy6m7eT1Dz+5YGsjsxgAC7X2V0S264x5sbyfYzytoLLYORxysA7U/FlvIony" +
            "ogdDwFVBJH18HlQ2hh8lkcfGr91sSlFbhJquOnZC9MKpqxmoDQTcvdFhdZPK5U/4jX7LR+loKU1ztDuCdG6sgBszlOxfoQLqowaq" +
            "vvni0xrMeiBcL1aeLMmZHQNGUxP+iOAw0ipYe48IxAmVZZikzbeS5s6/2lLQp0+IByGbDfABYItyXwz4okQbvVJ9FArrjyK8Zcdn" +
            "6tNrqxDKVa7WBrJtaqcd4sD37fxDIHsRjB8Zt4ppltL+2qimNwX5KyYW4yqUhuhCozooKYLxuSP6laUscc3eL2yakXlhWUXzkMTU" +
            "fm88d620pI5N39FbP7FBr+V1jf27n0x0Yhd/1QlQ++/X6fKz3XPkUVgz2G6g7AA0J0ueRjKXMYMLXYW/rByEzsEe0MtH9lw1aDi4" +
            "E8P1Tmbn5tu+Ws+d2VctAj4P/16TSj1AyFQlCHxkEsmJmdwDhxWSwuFIsHqqgFZ4SSRjnDC2U8wExrXguhqB9DYY7i6hcDk7mHbF" +
            "qQ7iRKuE7fMSdttFnD6eEyqStnH+2GL0CfiZcoum9QFbvQW62YLodebgTnOQbysHI1FS6TOsVy//S5STXuQbOQ4U0HsIQNoDbFzV" +
            "iDQn1pVjaF/O/ADS3+8a021/Ebtaw9G0Jiiixki4VhyMdARCZrWNgJigvAppPS2HlsWOVE1dd6HKIZdZFfnN3rJnv8tuyHqb7oYs" +
            "8KkCFi4QC0okih2okcFB6joMt58eHyJHozZkIPKkfEZV5X03OOcpMr4Ppcyd6zBwYCX6fuxrOxixSYNTrtT7x/YGp2qzxLkxrdzx" +
            "heN4Dc/hF9dYicDCYY88UPd5r4Gw3ZplyU+qNf0/TBlDuZRthqJEHurH4W6p5xbrfSGDWsSNNQyBm7Rb/WkN7PL7QYyLCxEmBLMs" +
            "9k1U4DBIcI9sUU48GDSdxqUa//lq9w5gcszO3EWkH+PRQAXwwM04K5fKd3yKyV8XZM9DcxzFkdqJmGhCUkujv4efMiJ2FRtrkwOS" +
            "qnldvTc5q0mnV9lVFA8xtwKVOzOZ8YQJHbbvoHitwWXXcdSIPtW+0uYKRi02+CfTuhChWWO77Shi+kpYPQABP3spvPVe3o6AqBMl" +
            "LqbbrJruw7LY5MuxdbgZ6QckdPNMnFauby/0gmHlOn/iKrVQXAZTIK+esGbWeoXCft3fluhPI5DQEmf8R8gI/rexuSSI01TrcgB6" +
            "VsE+HyKuGgZ+Yv0DuF9FSmgPtcXCQye8ovrVsxV7w89CzW+KFFipM6WviecgCuykUNr3yCPpB5cZefPld+TcEzclVU3dbHxbOPHt" +
            "0ckMJgUclN/Wxz0Ni1JZEYEqMjmHxGV2hNm+S4OOrVEOn5KA6gsuQII85s5rXRC7wJA1cfJncxZPTixmBLQtF6P19J3vXnhjabao" +
            "nAhEcMbwm5krmj827o/jU0eh+Nd9yr9M+XXbWht/QYYJsEZcnrIpAabebZMw2JE0mIzL0OEo/kgSbh1krB77qy8xdGEhzLrSAuAY" +
            "akm9OvY7p1eqlv+FoNT8jehg4pWNSsXjWc8yw6JJsJ3OOmCG2X+Qv9bIKU3gfqcFpSgRqWnSCJdsFMRwr6hl3yACNS8+geK5007d" +
            "23VIq1QQPBhqZPXHO+nk1CHoVkQqgGH46utAM3vhOFdn7rMPHO2uWFO7o5uHMVIGFryt/rVvdmZMjx0Tmf1zg20nt08/eV2OtqDV" +
            "vRfLkjktFSswcR+xJpOa8RqsYi7C9uWJXITwVfNByZ9HfW7eRgwD3BIJhTSe96r6etEBN4ykJSQZfJgNXxuV78D8zT2cUYj/ggqW" +
            "58q+ptALS1sewUXXUAAjinK4aEKUuovmoV7ydJEOxgR3InjYQzb02izsY7L7+Vq0B2vMtxH+0bimRyOOEMlry0Z/x+Mkq403oVyt" +
            "zCfe86BUDuhQ74zXvSCztRsmxTp+UnYEB7xm+QJ6qh7BxguxTmxbQYUuXRWPVjkJgN1hcoPANj0Km6lVh4q6T4Y4KkTuD5aE4XN9" +
            "95Md7QNJ2SFRFzPg2NXN9elfPGh40sOQ2wEYCCL0n3TCDECsmIvnMuqeO50vzrvTeaX8V0N7RV4fcd9I/cSUFL9vWeLKS0p3EvZj" +
            "MXWn8SkTALAoYm2yfGfrWvCZyL5lJTVwryu5Pm5N5BzWBvuBrpKjU/I/5pHsZPiJpNC2LViatEKCDdyVlzTaaQWiLPrU5YjPMJwa" +
            "/2CoahlMFo6jWrGVcynd8NZZntAh3EoWtG3zugI7tqyDbMpeOtvFzHa7vDwmETOEG8F6Y9cHf0e4W2Z5Cy8DqvGSLcjOXcA5V0X7" +
            "+etykyjU5ncyx/f6Dxyg/UBLvf5oIFP4dEQr8qbtvq9fdWV8lIiwqAUVQSIsXKQ0pZ1OaooADpx+kGDuYiM4BoA1ogwErsazPiqB" +
            "2JdPmvZS4EbjvwniieXRPXEaAc8Q5I0nlm5UjNofVc19bwo3NghMHovCaem5t58kEhmR7Jut2fSF79P8hkKPLt4wE0PEe6thmVgY" +
            "w7VW0g1I1R2CZ2sxZBeYqYdR4U2y9Unq6KHfeBSn5yVQy3D/P8l1c3vmShGWKbDCuJQD/N3gbNjEvKA/wXqdh4iqzXcHAIHlfmA4" +
            "F3HXuQENgA+tSNaaa/FnbUsl4sguZpIYNQrhK8VV27sxJ7UmHtH155ePH66+mfozLxMLzuTH3lYdFAX/z0mQm9ND6PD7RQantEYb" +
            "fIlBTG+TzF1QQijJ7IJA/iQMqZ/SeQJS97MwpbHUjYzupMZ279VhNzZfLZy6oat0al7KhrIEMllb6Vj99CxNIZGFYzoVvwh9jju3" +
            "GZjZvYNEy3KEnlxw68NkHK9R8hpT9lpOCRIj6jyK0Kzfpm7cOWnt87aj4w54EMAi2qiLf/g0+WWVaFQ9R2IWPk8qoiBXF9BfecNV" +
            "qFk40yoHVKD6HEPlCiVMUrPXeuQ9nz+yizPzSJIN9o5e6jUy/0W6mK+1pBt4I0nUR0Hv0jHOiqaC8P5vXaFzfk67cszesBr7YnBx" +
            "2qnhe6LN/XQplYZ3NMLJITkBHavInIwmN2Qv9ez81hWHiQNn6Rn3vS3VpePHFCw6TyeNUQijt4+xquuFK7wJAGuANvi0WGx/E8Ye" +
            "as9p21MF3ef0RNyWmUaIkx+uBG0wYOBLm60WPr++g+YCl8WBD3VaZlenBssSZRiQDH1QJDxKkdHBhFvfTcqauRDoIvLYDiARfDvE" +
            "aO4LlFye7bjiQtmsbkC2dvkoYWPALp3xVrcR/tG4pkcjjhDJa8tGf8fjJKuNN6Fcrcwn3vOgVA7oUO+M170gs7UbJsU6flJ2BAe8" +
            "ZvkCeqoewcYLsU5sW0GFLl0Vj1Y5CYDdYXKDwDY9CpupVYeKuk+GOCpE7g+WhOFzffeTHe0DSdkhURcz4NjVzfXpXzxoeNLDkNsB" +
            "GAgi9J90wgxArJiL5zLqnjudL86703ml/FdDe0VeH3HfSP3ElBS/b1niyktKdxL2YzF1p/EpEwCwKGJtsnxn61rwmci+ZSU1cK8r" +
            "uT5uTeQc1gb7ga6So1PyP+aR7GT4iaTQti1YmrRCgg3clZc02mkFoiz61OWIzzCcGv9gqGoZTBaznmeMqE4U4M3rZKPtHOF3K4lQ" +
            "zoc/BouRvlH3Ywfm+PFLhoEBGywOuSb8R17qOkJ6hWZbRDYSPpfMrxD182D9BGp4xsTWT64V6dtKD/rKxzIhncB9doDDVR1uxUl5" +
            "Fs+b0IOSYkhYQam1jZU4KHwfEWGZCZigc1e3PTOhQ61d018eBTu9CJ8xOZP7jgMXvOWqcqfLb9173oI037TY7ABMJzzyLdmwGqtT" +
            "abHnImjwQFI3Cgs1cSO2/1TUhIqiGS8krNGmkOTJuNLuwbt/shPjDS5++UaWXKRlJf6Ia+8wdeggv1pWDFkqpZS6bNxwj8h019Wc" +
            "4kUpmtoYbfZNwgL0uL62K4fcW+R9D3VZzjEQLaEVCXFt8gy3UEpFZwC6ys1MKLOt9dq8GnTMwE3CYIUbV6Y8qqCG6C8F46tf1fjH" +
            "LOYImBZ2/Op469McOCpaQtJjc1Q3/uLexgMpChOb0NnIMgKEXVYejiU9NojLanmL1rFEjIGiXgGQnY/lBCFPjTPpwWRSH7TPnzp+" +
            "/Wh8GUBBI2kLuyIYrPr7kuBRd2xmuaeTB0t/yf+UliSVMDnhgOxcSK732HLFsEP2etRVFHBOiQa/SVORvSYOqdFinD/XnjuXg8Tf" +
            "7ifxRx1hEmujEfSkID57bi7Dtd0N7xdlRrI1+TSoWKWZ8Iqv2/OC52/tmjj/cFbseod2F/wFKHuP1TNsyiUKY32c+FXLErAQnaQc" +
            "3Ge9ItmhccUaHdBqlbeAmos0Vwxm+2huwP0e4aWJrd/RQHKOXFFhlF3j8Z811E1fXvWGzlSN4tJbBrqpWBvt5g4WLjKE57OjCRhL" +
            "ANrD0/k6qKYsSMY22JIC+orM6DsDFWAIon4njJignoXEqgSTJi9ErxnXm3dDUDzpMUXgRvR8KvLI22vzubZpp7wwgStCH0/PZLSC" +
            "ORGQkazJLbjqriBadUl4iCnkPUo3vyNSfwsTZb7+7qt08GLltZY/xw3d9yEPPlMU60fBJLtzscKXzW32g0FvmVnWB05M7wGy3nn/" +
            "WbaZ8O4Pa8ZYgSODDjePq2zjxX/pFOWEb5a76BxGoBinxJ/1aPv9U26NcjYaPkxP9C6xSjLiVomOQ/kGJBMJzWYVXccecUHIlSk6" +
            "y4h+dULT4R3PwvIHznBiDKZH3sypOzW/21WlSwGRaRlfe6iQnYW9oRd0IDCai9iTSVBAarzXPIpECOTQw696otZz1WeG85sx7bQf" +
            "CzMNFlc5lwC1jNxc9ycRqoIDAj9avit5Pe+5YVtI+GAqJfo0L6MSuNGA9i1tfTjnY/F2JgWsVJ5Os8nm2usbuneu2aQssMHsmP5l" +
            "ENL8CspFlN3ffJIhTepkspytwId41FK3KOAiUQReYUy1XnqcxjIfObZxP84zpflbghxV7dRZQ2yDJbHVNCojmVRT08n+3Gv0LpWM" +
            "OOiQqFe0iZbkwOxFHn3CJyGyL9a4qhQWBJ18xzsJmN0oGBXg808Sr6RSEYfPvBebq8QdSQJRQLCaipN7Z19H6vquzcOzS9tKcqGF" +
            "Ze/hc5F/jwGNzNfpb9pN4+tBKVzRxW43eKB1Gb0PqQxQ5g1mCj7SnvXuIP8LYsh5gbtjNfC6IpKA5djZ56PxZC2GBlZYcMv99n4D" +
            "dEI2G2oAPBNprWDBMd/8rCuURI52t/csWrk94qc68m2IhN6L+HdGaL4Ool0apgUHTjCX+0gIyr8knxDQJgQCCpc7YOdYwbPJ5XKN" +
            "rJEdqbXN0U6wC+z2+du8BnZx8JQPEUlmAKbIcHzxftw5p+sagBYcOlSTuV8X42lEe5BatCSqykBWxFdvoISW5v5u38/oi0JeYnq/" +
            "lbavJ2xldI6+OOHqojKZgYo0d9bFN2oN+DA9HuK9LCEzWbid8zGPVX3Y7qMIcyOGwkHUwKX8/Z/VtweepBBGRy5c7cvQ2gUbL7v3" +
            "w3VDKCqYKYyFXTxQ4PQSS2TOeQz/SsZo6ajM8jW6A/XvLQGashVt3iCDayKHKz94Y1KbTfuh3a7XH61IGJyCx9KSfwlhsVOr2foO" +
            "iUWIFOQZJUw2E2dPPlvTUSaydfrcZvAN/J12j6LxBV+55kCvgOn3FnLfQZg6mhcullbtN6hTK/tPkJda4B89ChABvt2G7HHi5Ep3" +
            "lGsvAydVW8r4BNbb6x7XaXsVv17H1dR/DETeB2hY0YwwI9KRZ2yEnKS4Dm05KYOSwYpQSVlzsCIspsJMvFIYiHAARmKxiZ/qgij0" +
            "rQYSKhQPTiCOGaylziWTXRH9ydq2Y7vPasx+9qB4QlHheTM84y02uguhyJXFRe4+CLObGhsmQ6cyYCSq0P/D8gKjbrfAvTWp2PWB" +
            "me80dGQh/nrobz8ctU2HV32rhbTZnmHNS64x+TtIHUfnfAnL5RPTXI3ExmWLOFTzZ8EuAWh2l/NewBm7G5avFzP0e13ncYx9HPcO" +
            "I3CE3jiAP1wHbfBjZcv2FequgqbU12y2KdKqes4RFtthnryLkVX+jcVfhunZUA2xolMQ5u3aS3mFV1pqn1bo+pQ+30ZUMaOtJ0PN" +
            "PdOZCfGBx+MwCAUdJTmP7LioAhNAC9HI2PIkT6QS3JB8SFs34jpO603/HmsDqXUsh5OrlY7PoQ+YLRRExG+/iTIam5qnwiaz4aV3" +
            "IfnD0GD4sr1irLc7iiBJGG619eWgf/tp7r6dNMwG1itRfkJzgyLvNkE8tChZdABm/YhKZJJS3QxFR+QKudVy/CoENVgf4EzKL7B4" +
            "usmcxkFslX5avOYSPxmWUR/uE4XZe6I8dc30eWNMowWR9RQKA7l0c/Pp3vxL1A61rBjIsIh3lKm2xODMZT5d4gcBkg/2mIo0NiS9" +
            "XOcbKbj9CDg1wNNvMo+EcjGn75w3u4vkPWkicWCQuqqzW0d/Z8raju3jk2v7alKBpUXPwVOxX68hrez3yU/6bcPLYQl88eVOF1iA" +
            "VTmdL4kscMYtRioe8r7VzgDfK0LoWaGbQxXQmgKyoMX4+ceD0UQNpiZ2eFDr3dZeI1RiFjtKIBwzSY1A4RH/3IwLtGSuVpfXDHqZ" +
            "HcKHGtJNqKT+q9hXZkieLoJ9OoYlJ24Qt9toKOqfBL8w8Ab08vpny5AXqDFDORWCfVxh7VlFPSG+QPscBgkrTPaGgQBk/+G5lvBW" +
            "OICMAY4syVcb6nDm7MqkY0mv5xOZtItgqkTUWjqwpjSnn1B0ZhYOni8/GHuyrpKKT2VGX9eclYR+TsgRGlLCaXF6xIcmNcea/QjA" +
            "ze4STdzRw6lIbQPBf6WNKB5T+IPTdjKxJDBVDA1vJUf3blTgtrferB07ICr1699LBzOFs9jaaNl8da3MoBAE4ruUPon8D7o2mBlY" +
            "PALFSvMFH93xakLlnS7Qc5vSd9vPiJOia70LUS1eJ+9duOhscjciYo/5kUGjWykK/nm1eOQU6dW8xuOXv86rI6HW/Du0kii+Q7LT" +
            "OMHsv0sR96gO4c6nuVg8kQ/WdNRZYNgYo3nmHWW1Ad7ZFK5Rc0ReT/CTyKI/rKoEOdolYU1pGxWEtkqYlaVQmSc1W/EQiZuaMUIK" +
            "kEkmFp/Cfm2c3ykiytLq9kAjd2fN3I/EHgcXPf5sYuiMAvIcVsY+Tggs/8fRpMxmuuNIXGRaQQBuwFfi64Br3RNfs4eU+C31gSSC" +
            "MLjuNgwfrzd9cq1jePRF74bbiwugcEb91VRVaA3pfC5q5J6xjbxM7SD5jvN755a7z9ehejoqb7A0piFxUvsDyRkz5cv6l9AvgwXg" +
            "f7d1BlMJqTJHhatdnRLDiogrxXYavZM12vWcgmMHqjTtT+9iW+PHAI+pE4V4iegD+teEcCrMdMuo85kEl5E/AuEeWnZSICOYQt0m" +
            "Xo465eIvlWpIf2WhCnkxq3IdLaT5RVan5BIZLr+NcaOunmuiHA5gyiuyoMVXWdO3Ocknbf0FdTMXxPzx6dHNexhMXPbntP8lPCwG" +
            "0LtQ5ihkiLyvwxbOuh+5C+qf912B2HNnX2F6O1X7bNngsDCbS33G7m9uUzbSRxVRg9UNNySUDEZJllhDz37UveyaQQERVIsPnRpK" +
            "acA48iLfpYq2h3fWG8K1yEDcrYD0kgl8vpBmpin4sbMQ/k0hhgje8MGs6xS4PttEjE49aDJLZp90ULbsGDUTnFsV5BmP03GoNn/H" +
            "/nNpRqkPm/8eAAmzfnn549T2Qd4Ev6YSwrqCfZ6jvM7qxm80V+gNC5gF/JKAPjwut1btESOy9wIyP8rZZTiFjng7reWWPbGB7jdj" +
            "KHtqmrCguVFNdW3A0ITn6Zlh8WBYi69PxctZu1WlK6fm/cNF8GfJwWsDdvvvRB1Sil8zlyWDJnrMJ0wgFPi038QK1SFI4lOrkUkf" +
            "2pAIuKrP8vPNidtOB6wsfHJa4dfcVCleaBwxQCoWOUOHSusb9daGAb5upFyd3QZwkxfIjRDYR6Ku9KHSXWxClCSIdzCMLy1kGr3R" +
            "YiLglQ61OvoM9vD4ZcmSFaozQTsXgH9eY+9bRz8jvEL5HgQLKU70hIMCZv3ju5TyVDqCjgOMLstVGehy5O7IpmFLreURm7aJYqhG" +
            "1lg4sqQ2pZ1SdmQUDJwtPRp5sKyQiE1nRF3VnpeGfEzKExhQwGtzeMaFJDfFmP8Kws/sEE/e08GrSm8Bw32njyocUfqB0XQwsyYy" +
            "Vw4PbSdF9WxW4rS13K4fOSIo9+ndSQUxh7Ha2GrbfnevzqISBuC5ljyL/g24NJobWj4Ax0jxBx3f82hA558s0nGZ0HXZzYqRoGm/" +
            "CVMvXCXtX7rqbnA1IGCN+5NDoVkrCPx7t3rmFuvXvsThlb3MqSGj1EmOASedC/YHZo10WQr+pEIdu1R7EgztiSS6Y8Fh7NVtrRbM" +
            "U6jQALRrbKEb5Mbx6/pFJn0XihkfsYxvkNT43K6gMQP/LSAQ5SySgO5EpTwuL4T3vyX8k6Mqd8vYKWqcl39nX0P1lsLSeGk6cauy" +
            "oohL2dddObdHqeNzi/u9mUpyZBF50w9W/enR7/S123XiV1413mim6gYyIU2YQDSRN4UNW4O5qhqCyMcY1s1B8Fozbj6+FcXzSGDh" +
            "4N24XMmb31ErBDgJ+ViVTDtGzlIjDnpiFM+Pn9oFgROUxOdOtnyshlB+TyJlmjawVcoCwLPmvByH8jAe6Cindj89nnDDrwh63DMc" +
            "dWuK7kPdBKYGi7IKLulmQPpskWAB6hM+bZnDJZ0iQRpw7X541usI97Ofu8nKcas0z7dn0wwLxnyDoZaMSOOQ2EKb9MRNEKy/Tg37" +
            "8MdWZJhKR3eCS/XniSPCW0ksvrA6XtAgzoQU7Jza/i0VGAA4JJLxpbUfDl0WzNXF7zlSuQ/BjWFVRir/J1P2UOIDdh60aDGajraI" +
            "k9K8EoUwCVnZcqKULweGh7rfO678uGo85N7NfeWvoH+xqiaXPVQFc6jo+L1i5nTzo4Ap0RvLNkxjX26eP/IrXCGpNURpHXvglVd5" +
            "j0/AEVha+RekyG/hNxkoRQL9UdcyrWWn1IHbpIlwm79ZA/fa/HO0+gv2YDyeR9mQKBGchqlG4HQQ8e/mXJGWFgw7Ga4x61BJ/S1V" +
            "bZJxTFMhBSmA27gH4uR36hN9b9HTwVi5Av7MXRjt3dAlNorXamGX1EIKedJebgHYjMeUhXVfT1a+opqCLz9rCAZ2jh6Pt2RAoCok" +
            "tlS6SsRICRIsqh+IJi6E7JkUAKvyvWWw3HjKbMmVI8ijz/sXWzAr5TrOpw28RH6m8DV/51dFIB0cImY0oehDw5OdtQ44M7vGsYfz" +
            "3q/F+dasaKUE9Bo5ae5RgUuzcjLpn3z4J2L/N6hNQRtOPbKDrXvLZ5jfY8DCi/VSPo3ND3rhWtUV44qMhBm17mnWTz1Ha/wDIh+T" +
            "JztDX8A+hWJ4d1UyiPj/fhqBn8fojihG/vJ/8FK3KWWUDpiStNodN9GZbefK9R7UOqokRM7YStnhLgoYaHDgUUFmBczQ7PQxGzgh" +
            "qeLr+gAwtm9kLLwXDwS6+VhLueSDdr6zkGwzoq+91zYTfb8B2/NWYC2G/a0ITM9aTitycxFbOYkQKp7IyaDSY0VeVIuVoTV5TfvN" +
            "pqQWpwIL07LebnqcxepA94JxxEjmZyZCfLs0jXtho48UPJvjUK4N5awJpbH27dwVw3UvUyBZkSPGlhIMSVwc8YfvP90lV3SAB8sG" +
            "mmqXq8K4nenBsNVd36jsK6SCOK5TosMo0fyvWwHnuB7x3repSCyBH8ZkxElwyAizafYNdaURzskEvkFjVE5f4IPYsi+8uhQpyjVx" +
            "XXkLBZSmWoiFtUCJNyVL4QCZi4ohUhqAWTYGj9JufYzPOTLawvrmUDNnd93Mn9QOFwct7nxy+JwS4gxG1i5eGDzv18G03Haq81hM" +
            "dEpREH7QR/L7kHvNA0+jl4ToPeWRNJIgqP4mHA+/J21ivXNo5FX/lsubG7BgVu3FREV4HflsPnr0jqGdrFz9MOme42v3hqvfx7Fq" +
            "Kjp/oCS2MWFC6xPZCSP12+qHwD+TFfBvp2UWQxm5IleVu02NAtOamDvVZgqtqgzjzKW7Wj6TDdR21lti2v45tpAqvEGw0TrD7r1J" +
            "E/VN8pHKoD2uqAY72CdjT2sZGqF75B9ntwPc2xasU3FGXJgzQAiSSyQUncB8b57dKyAXhrRImpenUpslN1nzEouZ/G5g6o4A8B5U" +
            "xDxMCi79xcjQ6PRCIXVlz96NxhwFFT/pgmnfEV2xhZb6L/eDJoAy06bOZLjhSl5mWEMCbMJV4NmJCaJyRP/XVldqD+t+LGi67DQO" +
            "Ha01f3CvYXr2R+2E1aN4OChtsjakI3NQ+QHLG+acs4++Tu8i+4zxeeWUuc2rMEWHqV+fEMGIiinHdBi/MefJ+JXSLYEH4n21dwRR" +
            "C1N+h2xIrvQALQuEQw38AZfLabAuZ9/ma3FesReD5wYYEatmYeH7zO5Zxhynvgraopplhruk1vLedyxP8BUTgB3kipgmJDavTvUJ" +
            "O6rvGion0sF9IJ2WYCO1/Y4lqZn2L3swY3KCqLihSVVtddjInP/xgXnpeECTt1fd00GjTb0zv/7l213of9HZcxtu4/dcBUqSRyuP" +
            "PZs+YtQ/VDgM4KzH3BLNOVD6S7OJUQfCiBCgstfq69WRw1YftDRkakL5z8RMMUZwBClYMg4hW59S8wPtzp4Zpna8RIXFHmiLD9CV" +
            "CMBfurbsucpFdFqMPJBvKJQ3NXwCpcl6OviNFq0i4hTGwMhV+aIlmgNxCyewT25T32t3DxOMcskuNDsZfsS0szJWzdOLpMJkCrK+" +
            "M7we+2Up2ELU3viWUXud1SGrhrlSmHbmaAiClAaVrWJGVCQ8rB0NKkmAnKC4fVd0beWup7ZMfPojKGDwW0NI9rUUB/Wozzry/9wg" +
            "f+7j8Zt6XzHzTZe/GixhyrHhRACDFgJnPj9dF3XFXGbShIXsni8JEhjH2e15NQG3geroWutOR5/+kiI20ImmDLvOPYgEqitqDjD3" +
            "eME3Le/DWHDXrxziQangRen9uqGQWY85Yx9sFd1vitpeQAUQUL3Lo3ORaRs4zEuHStYm2+eO9NGljfyZEZPkeb4xF607xjdWvURp" +
            "Os6Uci2LZEsiPN25FIpT8VHc5V2dJvxjmOAwhFtckSvU9sHbynUWTSe6KS+BvF+g5MjsnpABM88dECDVHKKw3nSVDB4ftMePFcyj" +
            "kxpH++gZWqynT1dvc8Wm8uJIWQpBm4KSuHvp520Jh3eZ00O7y42pekJUIUnjP2bN2eHfxIXrRdJnbgXuWJbaNgIRfahwBKEHtT1r" +
            "s4maKrL49yjm/XHAagNeDo4l9cN4UNHQ7Yhs+avvYRs0CDnJaKV8C3b+YhM+SlIk/7+v6jWxI6T0136GTJy2YE5/ElWqBoBl+jLw" +
            "g9aMLLfCAC7YGJdGDw2uQPOfOMZgj6DJ1zZS/2G4Gro3DraSVdr8RtAt3L1Wr4LRJX+ZIZ79psxRwsRqV7RLDyMHdXbNF4hzC9tv" +
            "sLd6wD8dKjD0Xyxk/idIePGsEAPysUdMe+rYJPb7yz73SVs1n37n9ZACDIbibJxyOKhQIGZCkamkvISYLk0ZCaOy4apwaXlThe4F" +
            "s30x3en6lkOb70rsXr/KogjUjSYyCjQvbgCuOYy15WXOHiiTuzo7BmOHEkAE1oBYYnHBWRMcww0WmiuB6LnPFFREAd5ayE8fPJVt" +
            "p3eK8N/j0iKDTpfgnRWJ+NWhx1wp68Uz83yt5OZFqxh0012LpZT5vkHta44R2RtoPWd8UahDZ4HbLwIkq2wi0y645EafAUjwyURe" +
            "cZ44rMgpNz6ESU7O1OPBdukziJEl9Y21SqmUi/nd8VgDYN86PK8yy6W3CQsZgGHaJhSFwDUFCP3uUg+yuU8MmtKhCoa22QBUH0xd" +
            "rYeXjmZ6Qlr357PQ3q5WxldvvJh48vxujGKSHJDRyvRyx1D+9lw0QczYcyplvWgEoBK0EU37EHsXI8+D6PM94hZ/1WScpn4o7ac/" +
            "j534xcT6vux5MJsbS0Vt1uDrYx5pXysGdx0hDnSwfdwswuGxNolZk2uq6jFHpCD/uifvcJWZw5blalt1oxO/QAe7GBpTLYrmVRXX" +
            "ojmCDc07NDI6pwtQ12jxg/nVQr2coS2Zhf3hfoA73MbJ64w2RkHApD8heVYwlvhATMFO7AmX2yqwJiwKZKOJbyfTWXRLoGqEFJr6" +
            "cGb0Z1+QtKbWzl7v/9i7cm5SSo+lhp8XXFVEvo4I0dqSAqmxugRH5vUHWj3IAA0u0o0cEQNpiK3DAb9lTejekzhDE7byceTwlczN" +
            "r+WHN66UIHZ3Hmzd++DqNSsfi8fzRXMYGqgZvLVtDGDQxCJ7VP5JPM969ljZmPzCBYozxd8dMaqCJV3uELNbErcbD0hTYqt9y5Ht" +
            "nucvnXgorLL34qJPOVGBY5vpyj65dbgk1CkVfAYjV38Oa+NhFtMUm70HkWyd/Bfuw5BkPtiHIc7hiJZ3E74g+Vv7dk/3N4xWyTJK" +
            "mi7x9juBflxrcWDfvOeNEIOFKxb1Ck5iRjQ6q5llt7qKf7YIGnTeP6a0tR5tJb9mCTmw7VFCs/AGDeX9xdlvDFhI4vOg6zEoOBLR" +
            "Q03Hoy3dM3npEWEnA9Do/ovjSZXMZ3NLdW4vQe94zcSvRPI8cJyou9cC2q4LrR+XwRkjMIAYUl2CTFfbasCp9KQkj19p0vp7ekci" +
            "xlMBRcuxnqKTY8IP1qHcVMi5lOD4jlUVBUCfG4kOXn3ULOY2HMrk1bj/AKwqz1CYWil8JoYdaKqEcrI97KWnBOpZNZI4nnFeNynI" +
            "rAGfRuREyfBIbKskArgu0yJDqFF8L9uBZ99gA1gyrzw6lKlKtfHd+YuIM+l2jfUlkU5JhD7B49TOCqHSmgDZtoYPUu79DE+5soUU" +
            "JtoIBTXACbely2GAGQtu/PJ4HJJijMZWrt6YvG9XWkJ6ZtCz5/ddTB9UjpeHrXsQ+02DzyMXBGi9ZRG0EqBBNFz2KnPYzPTK0ZD+" +
            "UMdySxubMODWbUXExfideey++ih+ppyPP6ft4j3z6GTVfxZHMeqquv8gpDax4cJrk1mJdA4hHSzcfbBpHmPrdwYrXzmi1xU7zQ2C" +
            "UxoYu1Xmii2jdVtqB0C/E5Vw7yfllsOZmbRNpoJkPsrnwU6JxzbLXQGjeuStFSyhu5R73UktzNLbYayrKzEGJJMM1m10wBBoUK9M" +
            "cW4cOBS95oU639lK1y5AUuzu/GWEP8PxYCXQ4O0YC7fqV1yq6X83RO9jUzzlsfqpuEhicmuDn6e/EgJWNTtLsyOyill9nRcZi2mH" +
            "d/l1NC8RlyK1GxO50aQpPZbPgFiN4UX3UfSoHvWe8sYqZg0W2AfzmjCBeUObzQhC2mp4HSAhH1sJnNV+/q6giDMFDob7jLrO45L4" +
            "xOuRVZg5yScEVNNsvHaOTw/UokHFGl/CCpVwfCZzAI++kEb2WqXiXv3/tshvA7DwMkfcZ+go3unv53rWjQq1LF4kCJ9gQXzwRFgg" +
            "PKNd5gEbFDZR65ucHXni/KSL7UslnZEckzHUSgb3bfvx17l+VLL6DoSpln23WclHJ627KbqCTWl7CxODMiIFZq+zj5dSeFtCyoGI" +
            "mWNT1QwHT990bGfZmjso2ofgFd3Q8w9QwczetFVwHtxiuJA1A07lns5rL6w5LUgREHI4WupzSf2rqsOxACY9N+j2wlYaLpiuxcd1" +
            "xGFosNG9DRn/pokjlOESpyuFBEUhH9hX7hgCwOx3X/iAM81uhs9qxtKVjr92oBZMMEM68kCl9XFvKj9/kuSMXL5GNBfjZKhl+Qn0" +
            "yKHb/oqi07Y+vMvDBIutF4F8jewH/tOAdC7IlzHe8ZiGZwOuMOlL62Zf5yecRtkiWoo+4eYrkW5Me2Fwz6z3nQCTlTsG5RpeclYk" +
            "KruJdaeqmm+mGApkzi+2pKUOfTWvdhkpoP1BUqPgFh317dXJfxxIWPLjsPshOCgCwVNd17M9zSNp+QFxNxPA+O6b81mF3HdjW2V+" +
            "P1H/aN3Uv1TiLGCMuKvHEsq+G70Ph9EJMyCQCEJNklxHy3rQueS0NJ9PecLqa2pXMtZDEVXboY6yg3PSH8axzETYqYTw6J5FBRVQ" +
            "jwuZHk5txDz2Jgza9MWo7xC8Ot9AiEo5bDaWDXi6lGKiLfy1txT6SSWCWf8QP1ZIqc1g/ieFJaiRKQ3KRWPZT7JDIskwHU664Aa+" +
            "AWI5U85dW/XIK9SQvJjq6VKIF+yURPAvKOVfoIK1r2vAs/thuNfnbjOPnG0u2NPkdUe7aWRUoWjWxKoA4XhqD52TGX3zA+2nN8+/" +
            "+d0ONjsjGwex0oaWPC1+Ne/25swacZos4q5CdmUJ3ARw1XPBIFU9l0sSua2Vq7DxnzGmEyp6+lGBtwwkpaSZ/BiN35tJH8f97l7G" +
            "jINckokFtB53JlCLy9ueQcVX0ICjCvI46BVvQHxNvRzRCH8CihZnSj5Yw7Z0Wqxs4zJ7edo0h+tMwhQ6C2Yh3nL0EY5GhPei+IGs" +
            "Vb6afCbS/9lWkd8u00UZu2L8tQ00uaOMY8VRNdTKw3m0szMpHjyLFM51bNgIcEi3VGl2BCAMpf6dIsfBUs82WEr09uR9nCfb6Xg9" +
            "yPj1ABOv8k9EsvFnL1z3e0sk/anisaBQempzm4e/pwoaTi0jU6s7qpJBZYUPAZNxn2/hbSw3CY86rQMLocm8MSWO15hAlfld70ns" +
            "sAbthureMn4VDsAf64IomWFbg9UQWsJyYAU4OQdDEYTNZua2uJArHRae45Si1vuK4NzziU2AIdE/HEzLdKRullcXzLpZ3QJH2hKN" +
            "aGQ+axiXpohe7kK9+kbl567Qdxuo6CpfxH/wMMYuKCC9EUrNcuuZ489Yp4a7N4Of5/tkmiHG3NPxlixcW9q+JTtjTCqM4lpW21T2" +
            "E43BMKo8NhB+uZN1PclDblG6cJ4OgOBqfO59RYquvMzURPXlwqFodEhQlb+chQ1GT16klBLLwIgYs6ugHl387x1AJ9IaFzTIlwYL" +
            "GXOSt9kbpX9X8sSJIlkJrOhr/uqP1te1/50ttI46bG0Edsfh+vAvMQWR3elfaQIAsgOmr3cWesreOGFO5FMm1WDsQsOC5tgfkCnf" +
            "xQcrsJg/R/QKqUEIrQEVUkl4sWfRi/eE/TWHYjK2qO34uFUjS5t5gfPQJKNvoj7OMw9mHDlNZRRx+XsM8zS7nSexTL3cN87jsEQe" +
            "+KcB7sGotlczngDZe9tWb9cXrHbpEmq6DtHWG6FefEtRQP+cx60wo6ULNtUqbkJmFBqLuUWXmqpflig6VP4fhpSVPk0Fn0YpGZDN" +
            "cWKT0CYtxd3l+U8seGjC04DLEQgYMvFjbeeDDf0TWckxQQcj8Mjeq8NptexHU2tVTg9hz1jt5I9k0hxQvIib9yL6jiuNP7fhOQMQ" +
            "oDhyfaJsd/tK4InUhASvf0ny2ltaZwLmcyFl65G+grND4i/2gfx06Jm0wNiudTUlYL87qS5+XfQMxhY86sT1mN8gjArvcLh6CVwG" +
            "pj1IiqRSkh3MhYckynkVsshuga7H2Thc8W+2FLQ5ALicW9TySN4j0rNYoYzfK3GXL5DzqMJfzMpkWbpFAS0Je3jDGYZ9BdVhvrl0" +
            "zjETJD76USJq8ClGdv+iHg38v0lCdeTWKvj1xTD5R1U7kXDp+54MAojsYpJ8NqZeLmhMn6eqsoqWIEMXB62876R+Z3ddi+ALvXM/" +
            "0+f0mE2V4UTiULHErAbagyg8BDohYA6gN4K762vAECadtTQ1CG2JHE4K2I5WbH/PVx0SzQMYlCWP5rfBGlpKD9BUxkERMptjqXmE" +
            "/tHt3CyNQJnukxuH9tuvyVIn5cs9/XKj6uhLpRZ63VOFq5r3sE/jZYAf1xVmM2ktAPkSNtCKflN1+j1zgn/ptRfOUBmhmBUPIM9p" +
            "/Zl4Zm/VGB+fhbKQJ7hi2cB0pNzkG/jF2qiMoAlSMY5rbf5jmvTmWFpI0TCLd0XUkWRUWay/A17j6B5dy4PwW9fniFEFTh0M/NbG" +
            "3zcrEwumtuKBj/8HlwY+7ckpo60/3TPDTcGAm6UjlgGvpw1lEJ2JIns07DlV8UPlQByqQSpGcp7SuaJss0cuhDXN9y95vPZu3syp" +
            "lJWr770oYcpKGhQ8h7G6Mk84DnpXJkxwXyXhLI19k7DgZ9gIwjr7u2AW9XGu63a+IcTIkse0Owok8kLuEVbqSUsCfNu3BESG82jT" +
            "XJxqQ0VN0HwnoB+G9I6iNcrr1lru8oqWCfdMq7G+nPtBMTa300hWDiFH4Y83O7Y5m37grF3HUVt9E9T+GFCkLgM81x3zY+2NBxGD" +
            "ECjnw9GhuSmYiK/MBRklPfjS8ehgKyIzyfl/pq3ldd7GzXMwkYJwLUq/d3pZpfprZnQe/9q0dsgSOp+p5E80ZMGFBpOH4ru62JLw" +
            "QNnjVwEAaRuqjJedQlxo/LCEMgRvbd9uy8Iaexens1UMI4k+S7gNgS+u74u1cv1EsqhqRt31UiqZZ8QsZcBseD8kFdwKvOaa6ZBY" +
            "6g9f28WAldU4Tib2FOyevUnOAs9To15iC3FUIAh5HJQWYcQDjKoQhnuK6wD51IdzKc+QNtn2n4FgBKk37kzsYVjgIJtB3iVdjTnm" +
            "4SyWaUt8ZnfIq/CaB5SSPAHiHVl1USMtvI5yoK2daKEfDWPJKLGjogl6MqhxHi6n+kZVpOcRGvLq0s54G09f9eS3/CY/LwXGVFrQ" +
            "tDrKJG7+BnYwFMf/6Zz0XoLbcGRcYnk4Vvhv2tO4U+UrZ4u/rMAVzbkcugiA1g40J5cPRUqVW0DMfde+47MzmEh+xe1sbVA10UQW" +
            "UtymibWEdNUYwbbLQ9+ug/fvmUICEleIDJ4ZSWrDO/EhC93zwq/oF7s92EePTT5rMZEKf72TZaUq+7KwE/1OIoVF4wwjSlS10Xzi" +
            "O5k5tI01EdZZf8VTrl8+1SwBUqb8GqIdfiVP0kFH6dQ3yIyghPb1TpQL8IhY7DM0+UO8nqmzd9yv532ky/tyL5OAcTLEz/hpW6d1" +
            "eEi9dMrYthz9ZHYTgY8FYe8f8bsr06PlwRIqJz8HG63OmoogMWIp8+r60AZthjD+sl5qeRXAGGzJb908SSGLVw6lsYm3rO2DLboP" +
            "NmbmTZ2rEDi5uIXgBJHDh1UD2+HyQtqQn0COlRmoAms6TJfXx4Jd2UvMnL8W7iT0CXNcYFGhAM0UYx6WCntWIkTfqmhGsHD/Lmdl" +
            "xiib91DeCCYXej3CbugNklqY677kk75HrIhuNMDty0SDzTzBVwupcO6nHyarsZ5x10MnxtjRa6ahITsMLpkG3Gd+yhpiWqVGe2QW" +
            "Mh637I8w1dNA3SRKWObk9m+ONcn7ai/a6ucSAb3gXVag43U9TuVpWTbvu/CjskJoeGGJla21GAhcPzFBuSm4gFN3lx0TgWONffN/" +
            "PiUbnSi/ERmz264jN5zFilKH60/9W/6iFP+U+MwgbAcc0g35kDqLc0mRxwJI0GByFyorFVEDlt909KSqgjkPBIzxhrDE6ZjyzuGb" +
            "X5Izwy0OXtlmtnyERQXeqEvPEFXIAJ96dix5CoW0mkz8UK/oVPf1vMJlCbr6OE3WbeIi1FJUXMFtNrEOl+WfsyTb+sdL/+Obhxjm" +
            "Xbqgr43qUCAnpsJZRx8wVvCeJiqnKIpv8b1M1kBKbALF7wlBtT8SLcYM4nL8nBYAkgE59tLAsKg4iZm+3RQINCzpw+D5cTozItjo" +
            "bre89GTP19xiIYCTYTxbrmZrSLTrendlD+7LpWfZAyuOuPVeJXXQlBeClvOqq8mD4VHI8kYQEXgKu52GjFNNee2hlSMVfnzOf9rT" +
            "C2oGtqJEHTKYL1qpHJA+v/6apGPsVaO5e1fM5EM7iHbVPXTRfWkuNQTNG633i/iBSfseTsrUkYTEKV835wX9j6xY3xPeQrJPcxpg" +
            "RTEZaA2FB3B2sT4YojTJOFmyS2Y1wZt9IoRrRC0z0rYbhVz+XtPqUpIp82yX7z+LVFOeJNv5ztTFehlCKLUmII6zUK/rx+ORnw48" +
            "wBIfL9oTrb/Re5oDERC7yIAaw6ycFUj05xZVo6hAWGB8yqn97UdWBU6UjZ23dOboYgaIeJbcTLTEgqZ1TVsuRuwwacLW7tDLiuRK" +
            "3WhhCuFXmdU5DR5yp38Lrgi6MmS8hpUlvff4J+nyfs9lDFEBgSr6zHdf3t/ih2P2pOBuFDsHNsZnqnMEefFtHDFFXSvwsKDlOr4s" +
            "q/vYcYlDk7lvQXAdWqUJj2r1Pf+M2YMjuM0PIdcXmEkAAqFP/JA3hiDP4ImXdhK/Ifha+ndO9tIVmrwGkG2c/RbvwpFlP9lh3r3m" +
            "jBGChCoX9AtPY0c1No1XyDNLmy/w9zqAf11qcLQfbCS+Zwg4sexQQ7LxBww7qphktruLfrcJG3XfPqe10EJMxqIs3DJ46BBgJgLR" +
            "6eT8xNhuDVlJ4/Kh6jApORPFrkXzPXGdqbrWA9uvCqwe/4riSJTNZnJKdG8uQO55zPWlJY5eaNP7entGI8dSAESWwBgiMYEZU1yD" +
            "TVbaa8Go+Y9UFARBnhqID1981S3nN8qwn6OSYsMO16DdVcm4leGHHGmrhXOzPO2kpgXrWDSTHcvl1Ln+Aa0rzlGZWyh9J25DulF1" +
            "k8k9EDa5fjDBPKr2VI0TWuLbVkxjjCq+2jslLJZbXNzG8dNk+yGagzfnn6dYu4aZ68/jShFyzSguvSDZt6UbGQuSc8g0BpfSJxca" +
            "7/xAHaCrXR6IwLMYlKTLEkYNXk+/lYWcdGhQSOX1ocLMvETURX2uimrg7nyecIAOgsPY5mDVQuzkTiZT3sphOHevehayAKYDX+kC" +
            "aQUx3ZH64S/wBG3Hdo60bDr/tS2dj+rX1uis/msiiQlZV3/E8vlxDHtNORRlDzMcZqJvzj7Q86Mkm0uBebj4I1W2Mu2oNf1ih4vR" +
            "hPd4SWexAa1SFakKCEE/mPRHB8WwK5Af3ymVk5sGqvF2yVAiWHTjHD0AjDgkXEDfIZp9Z2hKLZfn4GEFnoDY95E3WeHtYO9NqDZ6" +
            "ixGHjavFAijOhnL41eoByyW1O1vRx1XG/jEVB3dv/05eeRrTz/PrLgQnPrb99OUfL6lwezOjCBAbpeZHVKb7nGmhrI9zLL2wosgp" +
            "DGKgHsTsSX8ymeKyF1PQRVE0bWwORCaWDzWB19a/zXxaQUuUir4qZlLk0rm7CbgdFMytwXFlg9r1X+idbttX+Xg5XWOkK5JkfryQ" +
            "CyOE/E+xEvqzFrqu6fLDCtxqMEw/Ro482YkNE1ZDA+6Y8CDCOkhrnxjUGYV1iLTdp4L23q/KQsC3VpEeOIIU6Rh5kmtGFeG7XQKk" +
            "S2QNE/KWO6V83n7zynKyCdNMt88fq3RzvgT72e705Vo5YgiVBgCuk3CPy+fDsb8uHOAyPw/6M42f8Vu6IzEwm+igOuOMvDVo1Mc2" +
            "dYOIYHhAXOqJ3c1ndiVutK29l1TGyEImqFi2/GyU5KKGVW17DmbMEEni9s7w66rEav1IQSrBd7n1GS0+UodfK44omhJEnKa1BZ3X" +
            "2AfJ0l7vRSxxIaEK2uxXf/7/wqdD1oTATjQbJxbmR4pTJFnRTTwRZX0L0JCAxRqeDIvb+FGpY7OZT2FQPXqFKa9K1R3frPmjA5jt" +
            "LwH3N7hpICKBb9ywFzqcc1w1K8quA51E5kbL8kpuqSYAuizRIEGqU34t2YNl3WIBWjCtPjiWq0i389/7iYox63SP9yeTTEuGPMPh" +
            "1swIo9CYAtu0hA1Q7P8OTbuwhxYk2AoHN8ILtafJY4IbCWz+8HoekGCOxFSs3Jq+bVVYQHhk0rHl9V9OHVaMlYWveRL5T4HNIRUG" +
            "ar9nE7YQokM2XvQocdrO9sjTkvxSxXBJGZky4tRvR8bH+p977rz4Knykno09pe/gP/HqZtd9FEUz6Ki4/SKmNLPjwGmRW4t2DCMf" +
            "Lt5/smscYel1BCldO6DVFznPD4BRGBq5V+SIL6F3WWgFQr0Rl3LtJeeUwZva9w7lwSd9iaSCDcqEdYgeQuA5p+5Wb+L41zieCm6P" +
            "kZgi7+hockVn0E+VLjeDUysT7A8yLV97V/6lxnmcmgmUbQMRr62/Jsd8gLIjZpOjrltI9KkUH+mqPHQHrCAQf6byuer7CyExKMDc" +
            "5PxRQRV2eAjwYPHJGj7eVFrIKsQ0ujZ3bFLUYfZYUPqS52p+1YzDG86iBrQSt+tdtt2xhWklTlWbRLDZc8I6ANiOSwGZKTteY2Jc" +
            "GErflj297ePLcEZNxbjP+Y2g0buHqNIW23qKZEcXkC//Nc0MTJfhAoZZHIFJ1jM/ZTBDzP3TBbUZ5qEdvrz1iyxA87NxBJ8kq2ud" +
            "6uzkedWOCbYvXScLnGNCf/NHWyM/oF7lAhgXNVLomJ8eeuH/p4juSCaekh+QMtdJBfRu+PLUun1XsfkNh6qVfrRaykQkrrgquYFO" +
            "angIEIAxIQZlrLCMlFF7WEHJgouaYFDWDwRM3HdvZNqZOCvZhOMW3tPwDFPCz923VnMd32G7kzYATeadzWgsrzouSxITcTtZ6XBK" +
            "/qipwLIDJT406/XBVRktm63GxHbHYmuz0r4OGvyliiCX4hGkKIYHRiIc21TtGwHD73Rc+4Mwzm2FzGnF0ZaNvHWjFU8zQDnxQ6b2" +
            "cmwpPHyR549fvUU3FOBnq2b6CvfLotj9iaHQtT2/yFGWGT+FE+4ffpVsQRLmvFoFo0xjChT1kTyie9l59M11tQ7US7DIGKxzdLkD" +
            "/N7p8+JdPmUPkgEHqZR3iMzgxLa4KRvnNTgI/TSKmPZcvSQ2N5zvpz3ki7syb9PAMXKEj2d/R1vtjtrKYHEiabOqupBTwc9FIa9f" +
            "sftrk+OlgVJqfAlhyxdO5fHJ9+ytw236T0YtxnC+8h4qOVWAWCyJL50VQ5uhsgKa0N8AztVZ6EIrdiamDd3rUHj5+MWgRNGDx0kz" +
            "HCAR4UCNVCNe1ko7FmJ6DNeXh8IdmQuM3P9WrmS0nkhmVzp9gi6oTdIa2Kv+pASf6igG8DC/biclhmjbtxA2kH9QOSfGog+RSOpK" +
            "x/5GYqUqDLYg3SxNpl9yIdWPadFuDVY8oTI0mqdEu//T94WGPed4g/srn0BHijDP7drABK/clA7XuIgBXODzAkG3vIsaKNQGCzvO" +
            "B7mrxW+OFwVg8vx2EpxsgshYoNCWsmFZVEx0aN696flTQhFagJmJo3Ue9UONwS0ZCmazax+6HK5POlL4JH3WwvrE357wXsl8RRWV" +
            "Pu7YY0vKy/aTd+Kw9CZwqJKBManj7DP95mrbcRhJP+SktPEuqji/78xlnVeHegAvEyLSc75nEG3leQglUTes2Rs1wwOMXRQWtVvo" +
            "hCOte1VkCU6xHZt+4SnrmM2XoI10n7tdB/Pe+Hew/g/yZDiaQ92ULBWYgq1C5HAU9eviWJWSEgg/Hao171RN+SlRaZZ1SFclAS2E" +
            "37wD5uBz7hd5a9XXxVy9BvrIWRzp2dQhMo7TbmWT0EYOfdZaagXciMOQgXFbS1K6pp6GKztvDAJyihqLs2BEpC4gslC+TsBMDRYo" +
            "rhuMIiqA6J0QBK/2uWG02HzOaM2RJ8yny/8TXzQv4T7Kowm4QHqi9DF741NBJBkYJmIwpexHx5eZsQo8N7/CtYP32qvB/dKobKEA" +
            "8B49bepVhU+3djbtm3j8I2b7M6xJRR9KObaHqX/PY5zbZ8TGj/FWOonJC37lXtER58XDy1b6oSaZAHIIJLNMbVDcaHQMEI9xyi03" +
            "OBp9x7ewMVXO0IinwWcJsb0wvx34ZirbQdfd+5VSeJ7WIqiFulGbdeVrC4GXBZauYUVXJz+vHg4pSoOfo7t+VHdu5q2ktU9/+SAr" +
            "Y/NYQEv1thcE9qvMOfH83yN87eDymHlcMvBOlLwZL2LJsuJHA4AVAWQ9PF4UdsZfZdGHhu+dLAoRG8Ta7no2ArSC6etZ6E1EnP2R" +
            "ITXTiqUPuM0+iwepKGkNM/R7wjQu7MBbc9SsH+FCquNG6v65opNajDpgHG8W3myJ2V1DBhNTvsigcJJqGDvPSIRJ1SXY5I330qaO" +
            "/5oSkOf4P7CWLLpHttc8xei7TxXzrArlyqO9XDiVC9Jw0F1k3BynfeIZYbEF2t0QqlV3QFpL9JfMpjuorgA93iFlSW0fEYCyTpyR" +
            "oVSdIzFf9RSNn541Rg6UTSISm8Z6aZjbLSbO1u7yRCdzY8nYi8AaAxM5+mhm7IgG9hhSwjpKDCj7w9WgyGK+50xYYF5FBGrEU+bv" +
            "hG/ZF1u3g5D8KfGFIIY0vOoyCBurM3l2qWd88EHrgt+PD6R0QvnRUFFsCe14Km7gmrWJuEjpJP2K93/jkr/L06V+Pi5rtDCiJXVW" +
            "/wfNHTfhz/6T1CuHAeR7s3ECVw2tNkOBr1mZFseOjC/Bch65qw3izaS6Wz+SDNV311pj2/84t5ErvUCx0DvC77xIEvRM85DLoTyv" +
            "qQc62SZiTmoYG6B65R5mtgLd2hetUnBHXZkyQQmTSiUVnMF9bp/cKiEWh7VJm5amU5okNljyE4qY/W9h648B8R9VxT1NCy/8xMnR" +
            "6fVDIHRkzt+Mxx0EFD7og2jeEFywhJf7LvaCJ4Ez0qfPZbngS19nWUIDbcNU4diICKNzRf7WV1ZrDup/LWm77TUPHKw0fnGuYHv3" +
            "RuyF1KJ5OSlsszelInJR+ADKGuedso6/T+4j+o3weOSVuMyqMUSGqF6eEcCJiyjGdRm+MObI+ZTTLIAG43y0dgVQCoumX7SQdizY" +
            "9dNcm9Uk2U8TsWj2vwc+s6mGac9bP97AyXO+uTkjFDaBHsR/ZtICekK9XmN8DioGr/SXKM3LWMU8UkD+/O53li3R43I3wvL/Chml" +
            "+EVOuPttJVb9cUEu96Pou6pacGB5kY21rQAQRCcpWaExoJhLb48FC5l7lWXrZyY9A4UwpwkBq8O2Oy+E3ZJKn/NX5UPmugznjODU" +
            "OHQfBMoV4Ygik2tRid8aUMh4ag8yMw1JG47HbOy8spohFxyU6Z6o3PGA6tb5g0eKK9s1FkbBfq5knF0dxrBT1whN0BiHYm40YRKd" +
            "rIJU5Ei38Ezv7aTafRGi4iBVznX6Osx+eHDtQRqdIrvJs58I99brZ9PPt6s0ynGWjIOhxnwMC4rudWszHHrcsgoGiwSmQ92RYPps" +
            "ZkAu6cMlbZkTPgHqIM5e0LA6LL4tFdr+7JyEFKW1kvE4JBgAxe/M1V0WHw70xEKbkNhI4/vwTg2sv00Qd4JKR2SYx1ZbSSPC54lL" +
            "9S8HopTZcglZ/Lg7rrrfhoflr8195N5qPD1UJpexqqB/YVXBjbkPOVJQ4lP2/ydGKpqOaDEetAN2hTC8EpPStohPwHmPlVd74Mhv" +
            "F6Ra+RFY/VFFAhko4TeB26fUrWXXMmLm+L2o6AVzG8sp0aOAdPM/8m6eY182TGkdNUQhqStcRoEOKJIE+QhpgntWBfGrTRK0W3Qd" +
            "A+KGK7Vszm7j2mKiGcNcp98Pu2RjrhTryf7k9UopchiFFhC+g2Cf2/fToa8+DPAiLx/qI52P4UuqMyEgi/iwKvOcrCV4xNcmZZOY" +
            "cGhQTPqZzd13ZjV+pL2th0TW2FI2uEim7HyE9LKWRX1rHnbcAFny5t7g+7rUeu1YUTrRZ6nlCT0uQpdPO544igJUjLalFY3HyBfZ" +
            "wk7/VTxhMbEayvxHb+7v0rdTxpTQXiQLNwb2V5pDNEnBXSwBdW0bwICQ1QqOHJvL6EG5c6OJX3FALWqVOb9axQ3PvOmzE4j9PxHn" +
            "J6h5MDKRf8ygB0PlCiVMUrPXeuQ9nz+yizMX0F95w1WoWTjTKgdUoPocpBt4I0nUR0Hv0jHOiqaC8PNIkg32jl7qNTL/RbqYr7Vx" +
            "2qnhe6LN/XQplYZ3NMLJ/m9doXN+TrtyzN6wGvticBWHiQNn6Rn3vS3VpePHFCwhOQEdq8icjCY3ZC/17PzWAGuANvi0WGx/E8Ye" +
            "as9p2zpPJ41RCKO3j7Gq64UrvAkwYOBLm60WPr++g+YCl8WBUwXd5/RE3JaZRoiTH64EbTxKkdHBhFvfTcqauRDoIvIPdVpmV6cG" +
            "yxJlGJAMfVAkQtmsbkC2dvkoYWPALp3xVtgOIBF8O8Ro7guUXJ7tuOLC7xb92T9lkbyaFdKcbZAGWvghv/ZOd/rgzyCGEnaXiYA6" +
            "9/Bwal1/yFeNNi+bSzML9BcqNUdjT+a93mGEghGMdRsJt7WnPt9kmKo7fou7tkNQ7LEMB/GyJGwftDgIZ77qofLjEzkpMNjE/ORJ" +
            "WQ1uYBDoeOnRAibGTELQMtwsoi5vdErMee5ASOKK/3JmzZTbA9a6HqwKr/NFrsWpnXE9Vk2DXKjBa9oiGMCWUxmBMSNGe3pEAFLH" +
            "jiWl9fvTaF5V3aDX4ZW4yaOfsMoOw2KSfF8PiDfnLdUUVI/5Gp5BBJlRzisnfShb1OXLHa0B/rkFpqTtkzRY66tpHIc8s3OFrqig" +
            "PZHKTfJrGWNP2CcGO7cDH2d75BqhRlxTcRas3NtaPqW748yqDGLa1lvUdpMNQbAqvLaQ/jkT9b1Jw+7ROvAejgBg6vxu/cUKLjxM" +
            "VMR1ZUIh6PTI0BU/HAWNxs/eJBSSS0AImDMrIJ7dfG+dwKdSmpe0SBeGi5nzEjdZmyX/13JECaLZiSxo635qD1ZXNX8drTQOuuzt" +
            "hPZHYXpwr7GFEV1p3+mCgDKDJi/3lvpKXrjhzmTTplXgbMJDAmZYnxCpX0WHqzAYv8d0iinBiC2BldLJ+DHnUQt3BH21B+KyNiht" +
            "eDjVo8sb+QFzUKQj7yK+TrOP5py5zeWU8Xn7jGGmKQ+1I94vTqVccSLWjGo1k3xTOiTFoQySS+lJxP1FhT7ke4D4KJxDRIkzzO7Z" +
            "w9JtDlU/ojE3maRHuPzQ9IaIGSvXBQg4zQS6qMZsjRQGB6zflw3Uu4sCX+PwAUK0v1dPd2vdvur6UEESWYOaiqBj8f91EZ9vgctb" +
            "o9OVsWJaTDlR+yd+1cH5x9yd813Kf3Yd9kCOwi4aCWWwaBy5H60lc6uRgjKq4O8w/uVp2HIbRhaWPe3bYEjJyPWQdOGz93kDLBAh" +
            "0XC9ZBNu5noLJlJKPOent/ItqTu87M9mnlSErnhWZwpNsh6YfeIq6JvOlDSv2hg2wACPXhcVtljrhyA+mHdYMS/OqgeZQOJCz/ZO" +
            "aq0iBL4o1SRFrld6Kd2HYdlmBV40qTo8kq9Ms/fb/42ONe9wi/Mjl0hPgjjH5dLIDKfUnAbfsIAJVOj7Ckm/tIMSINwOAzPGD7Gj" +
            "zWeGHw1o+vR+GpRkisBQqNieumlRXER8YNa14fFbShlSiJGBq30W/UuFySURAm67YxeyFKZHMlrwLHXeyvLM15b4VsF0TR2dNubQ" +
            "a0PCw/6bf+q4/C54oJqJOaHr5Dv17mLTeRBBN+ysvPkmojC358RtlV+PcggnGyrae7ZvGGXtcQAtWT+k0RM9ywuEVRwevVPgjCul" +
            "c11sAUa5FZN26SHjkMWfDCHYMxfxq19yVNscUqNeyJQ273E4gLk0LgHuSNy4WUdO9Dk+vqSTsQaZQ/jhVYX9xTrZ5PuJrYEocxCv" +
            "SkzfQrvVx3l7afARqlZk9bBFdXiNniJ/wsk/fOqi0Xr2xqlwJG88Ld335/4WCjIqh5fDoK7eJrYnH8zoCIKMHvwS4mzgobqEArcg" +
            "joYsRDG8qANaFc0YdNBixGE9i2ALZ1O/85iDTZJmD6UU7NYOWJ3XT//tiLW0is6cCUDrazs1HaaQmxNuGS9bdgdtUX4EwA2sXLKR" +
            "wUb5KeMb2ppBN9RQj8pXnwDl6bPmlRorBdNjzzB3y2hqI136liVlp9JJ8n29SxkfF4omffpF3K7U+G+QsYwAtKjQzFOtFvHr5Mah" +
            "G2ts7YkSDFR7HbvVbWHsY8EkuvYHnQsBJ0mOpEIK/nRZZo1HqTm3111L2UpyvZmL++NzwtL1ll9Df2eiiKuyOnF4aZOjJfz3vy+E" +
            "nJcpasvYKncQ5S0gA/+gMTwuRKWA7iySSGDF874Vbj6b31zJ3bjh4ILIqhqDuQ1bWjNB8NbNxxgGMqbq3mheNTeFNJGYQCFN/ekP" +
            "VnnTZBHiV9t19LXR7yinHujyMByHrwhwwz2edj+aNiJlfk+GUOa8wLPKArBVBYGf2s+PYhR8rE62xOcTlFiVCfkEOFErDnpSI0bO" +
            "TDvPCIehG41wgeAL8t+MeCLEmz3S/ZSKaw+iPOVH52pT6yuQStUuVoYy7eonnWJAd218w6D7kQyfmTcK6RZSflooJreFeaumlmOq" +
            "FAZowiO6qKkCcTmjehUlrPFNXq/sGhH54dnFcxBEVP7vvPctNCQOzV9R278xwS9l9Q19Ox/M9OKX/1WJ0HtvV2lyM13zZNHYs1ju" +
            "IGyAtKfLHsayF7EDi90FPyycBE5BnlBLx3bctei4OJNDdc7mZ2ZbPtpPHVnXrYK+j3/eE8q9wEjUpYj85JJJCRlcgweVEkJhyDD6" +
            "KgDW+Mmk4xywNtNMhEY1YDqaAXS2mG6uIfC5uxj2RSmOrwnmyaC+XzuWCNFz015n3/s8s5UvuUS11D/G67hMFvBI95TPpTirrQM+" +
            "3SJmSm4cH6R+4RpisgbZ3hOpVnRDWZ02RQ2XTiERmMV5apvYLiUSg7FNn5KiV54gMlz2F46c+Wtl74sF9RtRwTlJDyv4wM3V7fFH" +
            "JHBgytuIwxkAEDrsh2zaFFi0gJP/KvKGI4U31qPLYb3kT1tjXUYHacdQ5dyMDKd3QfrSU1JvCu57KW2/6TELGKgwenWqZH/zQuiB" +
            "0KZ9PS1otzOhJnZV/ATOHuOZtoq7S+on/on0fOCRvMiuNUCCrFqaFcSNjyzCcR26NOLM/ZDXKIQC53iwcgFUDuXIMdr+GEK2m70y" +
            "9btKtyF93waY0WlQ3cfoB6E1UbCupx3Q11dNeljvcKoRCLxsFCzTMA0SYERowZr5RqOlNqtSPC6QkoAZ+EO/jRxZrJyRZHfLlisg" +
            "1pUDSziTHy9Amc2G1cQ0Hg4X/+Pbw25+KklHN89fzvYlAeFrZfcV+wuFCUhTbeteyWdvxa3YVUHqs/wk8Z05iy2I1GKJ4o66Vhpx" +
            "aqR7j+ZM/QU/57F0PqYWBGFcXWMndeCpAoLS3PRPeXL6h/DGsp/uhLiX7SnkRbVbeCivEMAK8jNzqN49uWYjvnbpDABaD3zzwuw6" +
            "iibZniKBg8q0E3/MjE47oBuUVKKNi4Mesulu0Ug6QGz7BCUYlCA8RFjHOYJlf3BSNY//+HkdhpjA74kvQfn1ePdVsC5ikwmflbPd" +
            "GjDWnmrgzfIZ0z2tI0PJ303e5ikNH29351ZGYQLL1+vzNhw/Jq7l7P0HN7FoYyu7EAgDvf5fTL7jhHG5tJdrNKWoutAxFHq4Btz0" +
            "UWcqgfqqD0vIXUksdXQWXD6OFy2Zz86n1WRCWVOMkqYyfkr8yqGjEaAFDNS12Wl9m8LtR/CFdsNP4WAhRXu8M4p8ZqSIEzuc5Fep" +
            "CuKrDqK28erbEsRyKFQnXpYkwZEVC05bG/aA6DjaIlBzhwDMAZ1tkKzFv5ruxrfSWtivhEPM6lDGO8qrQLmUxzNpj9B2mbbfwSBE" +
            "6XeuDKwhGKBg2wGeZR3NeaahbNYpCzwmN4jrsNpH1NJ8QaJdGTURY238zjLg7d0o4V9NI4lo8ePiSTpy6DFebue6BhXkp1FasqqS" +
            "jjhbDx+1pPe8Zn9vRYYUGpD0eopkLr5GNnBUh7+p3LQewpswJBwiOXgWuC+ak/gTpWsny//sgFWN+Vz6SMCWTnRn108FCtUbAIw9" +
            "l/6j83PYCD6FrSwtEHWRBFYSnObJ9cQ0lViB9osDn+7Dt6/ZAkJSF8hM3lkJKoN7sWFLnbOC76hX+32YB88Nfitx0Uo//dMl5Wq7" +
            "8vBTvQ5ixdp8k7zVyypO432kBqYrEqqOScbgWswxwKFKs57NOWOFPYLhutBN3th2S6hXEz8baWrRC5RvF8dzrKtm3CMBNizoQzB4" +
            "4jtUZO2wDB/urVtQZ/bEOOrn1yLrVUcpg2L76YweEJr+cIBuJLRMPHpejbW4oJiEMlEFFb+u/bZsdWVPmfIZr2EtwfXmil+H81bw" +
            "QqPWvhTIkTouFigzchyyJZCp+XnSAjSPpyYnGn+bDlwYypxEfm3dRQ8A3xEKhjed9KXTCEhYHcJG1FMDIIlxu2uW7MP/zj6fUov8" +
            "gQmV5Mm920A199kv72Cx+PpZtwRoz0GXuYjlol3xd5INxQd0IXs/EusAJMKYbEFn6C9hkG37pwXcQguzigcdMt1774tqdH3HCg2N" +
            "l6CCNapwy9Jmts72CerXyLqeshtAI5x5f+xxiOb0SkhawyKZZVfGg3ZGS76tEUzx+gxP2ZHiScX1mkMXXA8e7sTUzSU5ARm0pPCT" +
            "ne0VhRQs/9s7sb8tzyHRX9OSibcxhBO9tR93Ao+bMGkm/itH41H3Ug64UzhUYIzAq7B+oVU8liff5T1rruR8zN67hoe5/a86c9hY" +
            "CAYulaOoIF0qHGhFNF5iTTfzPp9vgaLydcoa0CjpqXIE52O8+WSsM9bagNWmKRg24FD8A0T4W1kQbsmlFlaU4XrBTo545uDoddmC" +
            "BbojUSsHkG9Oc/9LVy8zrFLpDhQbOV7klJMSdu3zq4TiRCqSnhOcPttFCfhi9P7YtnFbvfUBi6aZcrhWxkgoorQmtY1CZnQEHIw9" +
            "LQppoLyAmF13VE3FjoeWbFzaAwhA0HtjaNaVNCfViO8a0t/8AF/Ow9G7Wn8R0223nzoMQeqRwWQgozYiRx4ffTdV5XxG8qSlzL4P" +
            "KTI45/nNWRUhl6HKyHrLbme/3rICFvCphiyb7h2oJIoLSi4Q11jhFw3P43hQ9488wmGJwGXJ3ZqBsHmvGUM/TDX9T6r6fmAlMHCd" +
            "64NTsUk7GOxrp2r2BvvHrtTxha3cuTGzxEGGCS+VA/4PboV8UQL2rEoVs1xzGgTlgSyya8lp5N1lpR7EW6DYCLxjZKkT7M754/JN" +
            "LnUfghEXuYRnmNzw1KaoOQv3JSgY7SSaiOZMrTQmJ4z/ty30m6sif8PQIWKUn3dvV0v9nsracGEyeaO6qoBD0d9VMb9Poet7g/O1" +
            "kUJ6bBlx2wde9eHZ5/y9033qX1Y91mCu4g46KUWQSDyZP40FU4uxohKKwM8Q3sVJ+FI7Zja2Hc37QGjp6NWwVMGT11kjDDAB8VCd" +
            "RDNOxlorBnJqHMeHl9INiRuczO9GvnSkjlh2Ryptkj64XcIKyLvutBSP+jgW4CCvfjc1lnjLpwBtyyQLYnyd+VTKE7ERnKUdOf5x" +
            "V+17hncW/QQpeo7UMoo1Vg1n+mlvwfwf4KSIrN7dZrwj2KBwxBsc0WuUtoGbX/SHz1WM49NaB7uoWRrs59BBc49dUGCVXOLwnjTV" +
            "TF47qactScc32ZMD+4vN6ToCDxcvM4XmsqIIGUoB28LS+C5FrhjWmnZCUT3oMEThR/UUYQmjfyaNmaGfhMWrBZInHk7OZbWDOBCR" +
            "kK3ILLnrr30r88naavK4t2imvTGAKkMSZL//76p18WPktJc+xgzcIVt0SHmJKOU8Sza+IlN+Cmz3gkBumFjXBk9N7gCz33j2IA4/" +
            "UhXqRsAlunKww5bMuJVsh6NFH+vG4G+o5hfqfCCCW8WMNA2AmrVa/GgM7fP6QI2KChAnBbIt90xV4TFJcY5tUE89GTWcx6Qb/vhr" +
            "9g9hc83P3USlHuLQQQTxwcw5KpbLdn2LyF4WZc5Cch3EkNuImWlDU0qivoaeMyN3FBpqkgKTq3hcvDY4qkimVthUFQ4wtgOUOjKY" +
            "8IUIHLfuoXmswGTWcNWJP9S/0+cLRyw3+SbSuxGgWGK67Clj+0tZPAEAPnoovfRf34+BqRIkL6farZvvwrPZ5cqwdLkY6AYldfJN" +
            "nVevbi71g2DkO37jK7RRXQdSIa6fsWfXe4TDf9zel+lOIpHRE2b9RskJ/3ZweOVJEpUqs8G7lwD/3uNv28e/ozzCeZ6Ei6nOdAQD" +
            "guZ9YzsUctS6Ag6DDK5L1Zlo8mRuSCbhyy1lkRs2CeIoxlbYuDIktiUd0vbklIwcrb2a+TAsEAjN58TdVR4XBvzMSpOY0EDr8/hG" +
            "BaS3RRh/ikJPbJDPXlNBK8rvgUP9Jw+qnNF6AVH0sDOmsteOj+2nxXXs1mI0NVwun7miqHdpXcmFsQcxWljqW/73L04ikoZgORa8" +
            "C36NOLQam9q+gEfIcYedX3PowGcfrFLxGVD1WU0KESDpP4nTr9ylbd86au7wtaDgDXsTwyHZq4h8+zf6ZpZrVz5EYRU9TCmhI1TI" +
            "D4CmHIp3hucM9diLfyXDnDrV+pONbAilO+JA4G1U7CyXTdIpUYE16u0gmmVHcGp7xKf8lguYnjAN7hFVeV0vIbCCfqyhkWStEwFv" +
            "xSS9r64Fdj6kfRIiq/ZKWajrHRb+5t7CdBdDU/nou/AqMyMJylhW3Lg2xihi8gp6PBjL8+WQ+FKO13xoUG51NFr0Y9bftF/pJ2uH" +
            "s6DMGcG1ELYEjNoCOCubA0lGmVdMwHHbsu+/P5REcsnhYGFcOd1IGl7QqoW5iHjZFM26x0/Too/745VODh5bhACSFUVmzzf9LQfR" +
            "/86j5Bu3MdRLg0EyZz2dBnOxn2mpJve+vB/xQi6JowXqxayyUzeaBN1/31Jr0/cwv5kjtUi52DPK57RAGvxE+5jDqTSnoQ8y0S5q" +
            "RmIQE6hy7RZuvgrV0h+lWnhPVZE6SQGbQi0dlMl1ZpfUIikej71Bk56uW5IsPlD6G4KQ9Wdp44cJ+RddzTVFAyf0zMHZ4f1LKHxs" +
            "xteEzxUMHDbgi2DWGFS4jJ/zJv6KL4k72q/HbbHoQ1dvUUoLZctc6dCAAKt7TfbeX15jBuJ3JWGz5T0HFKQ8dnmmaHP/TuSN3Kpx" +
            "MSFkuz+tKnpZ8AjCEu+Vuoa3R+Yr8oX4cOydsMSiOUyOoFaWGciBgyDOfRG2OO7A8ZzbJIgO63S8fg1YAp+yS6CEYjjM4cdIj8Ew" +
            "zVsHpXziqxMqp72SfdtPK8rU3WeqrS03ACKVCtBrcsYWblapSndoGj4Su+CDPNnfTNEoRlTq6PpjgjnF92Yj1ubrHg2x7FFarO95" +
            "MULpZVU647f8r75OZHRthZmhuRQEUDM9TbUltIxfe5sRH41vgXH/czIpF5Eksx0Vv9eiLzuQyYZei+dD8VfyrhjzmPTALGALEN4B" +
            "9Zw2h39FncsORNxsfhsmJxldD5rTePiopo41AwiA/Yq8yOWU/sLtl1OeP88hAlLVarpwiEkJ0qRHwxxZxAyTdnogdQaJuJZA8Fyj" +
            "5Fj7+bDOaQW29jRB2mHuLtiipKwxncZB/mcVb0PUKwo3uw8Ta3foFq1KUF99GqDQ11YyqbfvwKYAbtbaV9h6nwFNvCawupzyNR/5" +
            "sUXP4t02/BKCDGzm8GLxyQYiMEBYyHlpTi3k+MTcGTMQCYHKw9IoGJ5HTASUPycsktFwY5HMq16Wm7hEG4qHlf8eO1WXKfPbfkgF" +
            "rtWFIGTncmYDWls5cxGhOAK24OGI+kttdnyjvYkdUWXT5Y6MPo8qI/ua9kZStO3CaN+qWexgzk8OalSTHKVTSYunPBSzy3iGJc2E" +
            "IY2Z3sX0PetdB3sIcbkL7r46JGF0NNmvxxf1DX9cqC/jLrJCv4PqkLXB6Zj9dfeALeplQ/lvkmMC6RA9bprAJnnfMB92aIntQN4H" +
            "pQWIsQnJcqg3zLRk0A8IxX+AopWPniFCGXPufXvV6Av0sJy4ysRVZ5tJRHSBSPbkiiDBWEpL4JPbQZj3x04Tr7xNDvjzGwM7J5Hy" +
            "prYcDV4Vz9bG7C+9szld0yPNhxfvn9n9LhYAdR23azKZjbWLkNG/EYYzOlG6DMKOYlZFKfwkUPVT4Wk/593Ofuaso3yyqSWUPlcK" +
            "WtpxoZcsBIWEudw4rf+7NU9gXG2dPPEoXyKqNkdqHgZwq+v7vmHld/CggyrSGMjiNBorRgH+UtQxrmak14LYeOOWVHqMTMMSW1n6" +
            "FKfLbEfhDiFIVrfTfuA5mzu2jzcT1Ft9x1GsXTzXLgNQpP4YoB98J03QQ0Xr1jXKjqKG9PdMlgnyilruMTb7Qb6cq7F13q3lf6bJ" +
            "+XAtkYJzMMbN+mtZpXd6Sr92yNq0Hv9mdBGDjQdj7R3zuSnRoefDECglPQUZr8yYiCIzYCvx6PjSBG+EMvywXGh7F8Iabstt3z5L" +
            "I4lVDKezi7Wu74EvuA00ZORPn6kSOru6h+IGk8GFVwHZ4/BA2JKdQoyXG6oAaThOldXFgF/bSc6evRTsJvYLcV5iU6MCzxZhHJQI" +
            "eVQgRt2oakSycv0sZWfEKpn1UtwKJBV4P8Bs6g+QWJrpvOaes0qhhWM5zeDGSY7AMcxaBqR946oSK6a8k3zaTirL1dxmq6wsNgEj" +
            "lAvRanPHF29XqEt2aRs/E7rhgj3Y3k3QKUdV6+n7YoM4xPZnItfn6h8MsO1QW63ueDBD6GRUO+K2/a6/T2V1bISYoLgVBVEyPEy0" +
            "JLWNXnqaEB6MboBw/nIzKBaQJbIcFL7Woy46kciHX4rmQvBW868Z8pn1wS1hChHfAPSdN4Z+RJzKD0XdbX8aJyYYXA6b0nn5qaeP" +
            "NAIJgfyLvcnklf/D7JZSnz7OIANT1Gu7cYlICNOlRsIdWMUNknd7IXQHiLmXQfFdouVZ+vixz2gEt/c1QNtg7y/ZXVtTzmI5vgGY" +
            "6pC8K9T1yETw7JSIF+lSta+gguVfLyipzVZIED9Z/5EpJagnhWD+skPZT0VjDcrgBk66MB0iyQPtffOTGQ+dDjb53c+/pzeGlrHS" +
            "Gwc7I+bM7/Z+NTwt1+dhuLP7a8DY020uj5xuM1ShaWRHu+R1eGoA4cSqaNYMJIG3+lEqet+bGI2Z/KWkxozuXsf9SR8edwW0komD" +
            "XEJ24q6aLBpxc8Fw1dwEZQm5rUsSPZcgVaYTnzGw8ZWrbONarLZ0WMPrTDSHedoye95yZiE6C8IUoviE945G9BFBxduei8smUDjo" +
            "CvKAo1fQHNFNvUB8FW9KPhZnAooIf9kekbcNm2aX9h3kyZpuNNKNK8Trgpx9GbQq81HxfEX9PYZcwzhAkCT7/DGLdFZhe2rVtu2H" +
            "GomPIRz/AERoTD4woZNvvbCAdbwCEH7UNay+vxRnL7VsAzO651tIufoMB+/3z9NlBlJC6Pmq4TsiMhjbSUfNqSfXOXPjG2stCdri" +
            "9IHpQ5/GbXlBf2QlS+Vyx86lTvg2epaisd0I0KQBpxWdyxMpOooSWFeIRl3RYMqj/q4uhVVj2PBxcE0ozFkLT8G7lKiZacgF3KvW" +
            "XsKznuryhF8fD0qVEYMEVHfeJuw8FsDu37L1CqYgxVqSUCN2LIwXYqCOeLg35q+tDuBTP5iFI8zjipR1Ebwi+1n5dE310RaZvwWT" +
            "bp/+FezBkmY82mLdvuWPEoGHKRT3CExgRDY1jlTLMEiYLPP0OYN8XmlztxxvJ71kCzuy71NAsfIEDzipm2e1uIh9tAoYdtw9pLbT" +
            "QU/FoS/fMXvrE2MlAdLq5//H220OWkrg8aLpMyo6EMatRvA+cp6qudUA2KwJrx38ieFLl85lcUl3bC1D7XrP9qYmjV1r0Ph5eEUg" +
            "xFEDR5XDGyEyghpQX4BOVdlowqv6jFcXB0KdGYsMXH/WLuQ0ybOcoJFhwA3Uo95WyruW4oQfaqiGcLA/7qelBuhbN5AeyObXuv0C" +
            "rijNUppYK34k8dwlzuoMVqKPqSbhr16jNWnLEozFfUTJ0/wTtSFFpLqzCcTDQ1luTPtkvgUcqHgAOMckGQZ0UHzVju1St7Eiv0Yo" +
            "OoSGlA3sV6uZCE24iIVwY9+CPzTCgRdfLIcLO1SN2ZLB0CAKGgPr98/Xemo+XVMj20va4jEV9X9x4wHvH5EdXEd5/0rdc3vRucxB" +
            "Vf6n6DDliS2fOZzAdp32mq5CDmV+sG+b8ljpESvzpWAqsgIQdUhJdzNh9L0WlsbI4FttZu6T5NKmi/qQrIP5PfBRoU9sPLsE1B7m" +
            "J2e8yimtcjeqYv0YFE4baOfW+C6eMs2KNpWX3qAHa9iYWi+0D4BAtqagqDWZwkX6YxFrR9AvDjO/Cxdvc+wSqU5UW3kepNTTUjat" +
            "s+vEogRq0t5T3H6bBUm4IrS+mPYxG/21Qcvm2TL4FoYIaOL0ZvXNAiY0RFzMfW1KKeD8wNgdNxQNhc7H1iwcmkNIAJA7IyiW1XRn" +
            "lcivWpKfvEAfjoOR+xo/UZMt9996TAGq0YEkYON2YgdeXz13FaU8BrLk5Yz+T2lyeKe5jRlVYdfhiog6iy4n/57yQlaw6cZs265d" +
            "6GTKSwpuUJcYoVdNj6M4ELfPfIIhyYAliZ3awfA571kDfwx1vQ/quj4gZXAw3avDE/EJe1isK+cqtka7h+6UscXtnPlx84TvKKeB" +
            "O61QocAr0v+sWALkux3y3bSqSy+CHMVnx0pzywuwavUOdqYSzcoHvUJgV01c44DbsSy/uRcqyTZyXnoIBpelWYuGtkOKNCZI4gOa" +
            "iIkiURmDWjUFjNFtfo/MOjHZwfnlUzBkdN7PnNcNFAQu7X9x+58R4Q9F1S1dGz/s1MK333Wp8FtPd0lSE33TRPH4k3jOAEyglIfr" +
            "PuaSN5Ejq/0lHwy8JG5hvnBr51b8lciYGLNjVe7GR0Z7HvpvPXn3jaKer1/+M+qd4Gj0hajcxLJpKTl8oye1MmJB6BDaCiD22OmE" +
            "wzyQFvNspGYVQBq6IVSWuE6OAdCZmzjWZQmu+V+wn/boCW3AXoclhQgxia1q5cN57xLjgmmQve4aQKYeocKZ8279+1Voi3QwHDhK" +
            "SfIot0w05FCPiEX/ACIVD8tgE1vBGHdHzpMvPM2OeHNE1ecbycT0Ach2ZAqgQdjKrz0zud1To00Hl28fWX2ulpuDu6cRciY2nI3e" +
            "lU9WRmy60TqMQg7i1sWpfKTQddNhgPWdN+uyGQ01CxBRP5EGs4raWvEhF6yEBQQ5XLgtfzvpv2ddTv5mLCP8MimlFL7XhvAra3s+" +
            "4WX3cCADqlKYSLXP4NztHbxxqN+iKrbH6p74YxbU+gzMQ5Lb2XqUJ0vsYrSaq8aBftJUsS7mJFcCWFF8hW5KrPYCLwmGQQ/+A5XJ" +
            "a7IsZd3kaXNcsxWB5QQaE6lkY+P5zuxbxB6lvAjYoJhnhLmm1PDcdS5N8hcRgh/miJokJjStTPcLOajtGCgl0MN/Ip+UYiG3/4wn" +
            "q5v0LXkyYXCAqrqjS1dvd9rKnv3zg3vrekKRtVXf0UOhT78xvfzn2V/qfdPbcRls4fVeB0iQRSmNP5k8YNY9VjoO4q7F3hDPO1L4" +
            "SbGLUwXAihKisNXo6deTwVQdtjZmaED7zcZOM0RyBitaMAwjWZ1Q8QHvzJwbpHS+RofHHGqJDdKXCsJduLTuu8hHdliOPpJtKpY1" +
            "N34Ap8t4OPqPFK8g4BZkYmr3WwCHOKHTqYUS7czxfcnVrbEu0GuMlpm73GYWEZD0b3EpBmDGqBAckR68WceLeuB2fFo089k/d4MJ" +
            "JBvwOtREyqogNqQ3D8Dk9oaeDr+viOsiPgIa3/XWz0cMBRTu3liBisJS+eHqVBe2pVcKbZhQXX6C3UxBUznY/ZNR7zUduI7DaBND" +
            "5qIhtKDFnJ3/tddn/sRwJidOPI2rsLple0/bl6MVI0hK+Ens5T1cMICUcisErhlsnyqmCInIrJJV2mOVj01h+tJ1Db5A4wtC50tf" +
            "GAMy+y2bwb3Ot3/NKHj84qey8h9pAdEzy7mabukl6HSEeUUsVnMHL147szFGg0TL7VfBPM2sR76TwDRuiNdxnrHYxidD7nCpC6sm" +
            "H6dn3AaZYhrKfqGma9EuDDshMI/st91A09V7RqVaHjIWZGr7yTXn6tov5lhKJI5v9uTlTj117zZZaeC9ARLjoFZdta2ViT9cCBiy" +
            "o/C7YXhoQoETHZfzfY1jKblBMXdTgLiu27MZxZw3IxslPn8RvyidlP8UomwgzPjrh1KK/lv9T8eRSXNg0EgCDdIcB4s6kPmk9HTf" +
            "DzmCqisqF3KWA1EVm+HO8sMzkl+G8YwEmOnEsKjeBUVVEM9L2V4OLYR8tmZMmrSF6K9Q/HqfAMgKeSx21k04+tQi4m289fdUugll" +
            "wtZwn7DZxyZC73GoCqonHqaCRcrsVsA9zK1Gv5LBNW+JMY7tttxB0tR6R6RbHzMXZWbdB5hjG8t/oKdq0C8NOiDkTzx07jdYaOG8" +
            "ABPioVdca/rINObr2y7nWUslj2735YASHJbyfIxiKLhAMHZSgbm0rJSIPl0JGbOi8bpgeWlDlf4Vo20hzfnqhlOL/1r8Tq/ashjE" +
            "nTYiGiQ/fhC+KZyl9XXeDjiDqyorFnOXAlAUxpBIcmHRSQMM0x0GijuR+KnfBERUEc5K2F8PLIV9t2ea4M/zwjKTXofwjQWZ6MWx" +
            "10w5+9Uj42y99PZVuwhkw02btYTprlH9e54ByQt4LXd3WqNIbIrQJAkvoGcp2CWz702UCkP7wk9VepUzp8MiPDWPQkXF3+jKfeI4" +
            "g5ou/oa+QaKfgPLW+lMIa9QxN6Q5wK68AgASi2rRLR+Oyz4OA/blWQS5skQHkdmqAY290gtfFEdWpoychW1xSVH87Ljb1aVdzVxk" +
            "t5Nz+fdlh2mZF5vawf95zFv1/Vc/SsfTeCFutmMPqxm/GkbwG3AcKMSI4/g26R103m+XrXUj5qw0hJbzzs/xtedyO5AQQE5m3evg" +
            "aBViVCANfBYqBX+7dtcnyeq6PYJSmGCh4TpMryv0sSzke56SyJ3uYVB+qBi0SwywExFYJoHtXh7cqTKJBsYwyc/HWvatKpUMfgQo" +
            "v0BhXNBkeAAcg33GITs0FnHLu7w9WcLchKvNawW9sTyzEfRqJtdN29H3mV50ktoupIm2XZd56WcHjZsJmqJtSVsrM6MSAiVGj5Ov" +
            "t3JYe2Lqoai5Q3P1LCdv/1RMR/m6Gwj6p8A1/fDTL3Dh7P6UdVA+/EKYsBUjbsW+7ksPjBkNaDEwUhh6ylNp3YuK45EgBh0XyNbi" +
            "djoOuI7l51XkQUiQ8Z0tOd+GqQO0wTKHC6UkZQE/+HfOOCLgzFd/2KAT7U6m70rm8rWun1aANmwQYxrSYIXVUU8KH1+yxKx8nmYU" +
            "N8NEiEXZKdTogfveqoLzlh6c65JV2vxG0C3cvVavgtElf5nGYI+gydc2Uv9huBq6Nw62ds0XiHML22+wt3rAPx0qMCGe/abMUcLE" +
            "ale0Sw8jB3V76tgk9vvLPvdJWzWffuf19F8sZP4nSHjxrBAD8rFHTKS8hJguTRkJo7LhqnBpeVOQAgyG4myccjioUCBmQpGpv8qi" +
            "CNSNJjIKNC9uAK45jIXuBbN9Md3p+pZDm+9K7F7WgFhiccFZExzDDRaaK4HoteVlzh4ok7s6OwZjhxJABIrw3+PSIoNOl+CdFYn4" +
            "1aG5zxRURAHeWshPHzyVbad3XYullPm+Qe1rjhHZG2g9Z8dcKevFM/N8reTmRasYdNPwVrmW/+EAZMlXjiyMATiApGPsynDmG+qL" +
            "YJm05xNJrxeoy5D6Z/TyXGGCfTkVMUNA+yG+RT3tWYaBTPYJKxwGwmkaUsgRfk7HmiY1xIdxek3c7hLAzf0IwX9tA6lI0cOmNDqw" +
            "1FqqRA6eZhZQdKefkoqyrhh7Lz+VhNecRl9PZbPYM4VLB+vfzKB1rdl82miJ/JQ+4rsQBDwCGVg2mA+6g9NT+CgepY0MDTBVsSR2" +
            "MuC2blRH928lKvU7IKwdt96P+SJicjfobP55KQqjW5FBvMbp1eQUtXih1qsjv87jl/FqH93zBcVKm9LQc50uQuVrvZOiz4h32124" +
            "J+8tXgtRDiPaMRXzqV1wVtkeUKFcypY07XM6grs2LAPsSt66W0VM9js8vKaRswSbQfrjV4f/xzjb5vmLr4MqcRKtSE7dQLnXxXt5" +
            "a/ITqFRm97JHd3qPnCB9wMs9fuig03j0xKtyJm0+L9/15fwUCDAohZXBoqzcJLQlHc7qCoCOHP4Q4G7io7iGALUijIQuRjO+qgFY" +
            "F88adtJgxmM/iWIJZVG98ZqBT5BkDacW7tQMWp/VTf3vire2iMyeC0LpaTk3H6SSmRFsGy1ZdAVvU3wGwg+uXrCTw0T7K+EZ2JhD" +
            "NdZSjchVnQLn67HklxgpB9FhzTJ1yWpoIV/4lCdnpdBL8H+/Sc3Lw17yqS6RCHoALLtEZVjUYHwEGId5wiU/MBJ1z7+4OV3G2ICv" +
            "yW8BubU4txXwbiLTSd/V851acJbeKqCNslmTfe1jA4mfDZ6maU1fLzenFgYhQouXq7N2XH9m7qWsvUd38Sgja/tQSEP9vh8M/qPE" +
            "Mfn01yt05ej6kHFUOvhGnLQRJ2rBuupPC4gdCWw1NFYcfs5XbdmPjueVJAIZE8zS5nI+CryK4eNR4EVMlPWZKT3bgq0HsMU2gw+h" +
            "IGEFO/xzyjwm5MhTe9ykF+lKoutO4vaxqptShDJoFGce1mSB0VVLDhtbtsCoeJpiEDPHQIxB3S3Q7IX/2q6G95IamO+AR8juVMI/" +
            "zq9EvZDDN22L1HKdstvFJEDtc6oIqCUcpGTfBZphGcl9oqVo0i0POCIzjO+03kPQ1nhFplkdMRVnafjKNuTp2SzlW0knjWz15+ZN" +
            "PnbsNVpq474CEeCjVV62rpaKPF8LG7Gg87hie2tBghAelPB+jmAqukIydFCDu63YsBrGnzQgGCY9fBK8K56X/BehbyPP++iEUYn9" +
            "WP5MxJJKcGPTSwEO0R8EiDmT+qf3d9wMOoGpKCkUcZUAUhaY4s3xwDCRXIXyjweb6sezq90GRlYTzEjaXQ0uh3+1ZU+Zt4brrFP/" +
            "eZwDywl6L3XVTjv51yHhbr/29Fe5CmbBTugHKEFfvtp36TCSMr+GPhrdUnTOWKVUNd4nClmt9xGpFnUuRNlKTOLfPMOHq4/9/kWf" +
            "APuDU+c4P/JIt5WiuHzXpOx2r8DweSSYi3o5z8TzYlCsfnNDtn/B070X9m99GIqEDmrkFPqwINio7soZISw0DBCmxZGBKzppIvjh" +
            "8dsNZo079blVYXIeyxNnwmTWN0IqgFwFrrqCvKfmiCaxBD1t7UaWoBszsrOO6w+ayIxeCNDq+UnRm5RLhZ4SowlgMUec3MyJVtJA" +
            "x5e0HeUv/wJ4V2taqgvGH2gVnQFwXSlP1KFjTbt79CVsbs0jkPxb1QMtHHE2yWXjBplRk+C173BdpE9rjdcjDiinYC7fIrToSpMN" +
            "RPzFSFJ9kjSgxCU7MohFQsLY78165T+EnSn5gblGpZiH9dH9VA9s0zYwoz7HqbsFBxWMbdYqGInMOQkE8eJeA761QwCW3q0GirrV" +
            "DFgTQFGhi5uCanZOVvvrv9zSolrKW2OwlHT+8GKAbp4QnN3G+H7LXPL6UDhNwNR/JmmxZAisHrgdQfccdxsvw4/k/zHuGnPZaJCq" +
            "ciThqzODkfTJyPay4HU8lxdHSWHa7OdvEmVTJwp7ES0CeLxx0CDO7b06hVWfZ6bmPUuoLPO2K+N8mZXPmulmV3mvH7NMC7cUFl8h" +
            "hupZGduuNY4BwTf08vpny5AXqDFDORWCfVxh7VlFPSG+QPscBgkrTPaGgQBk/+G5lvBWOICMAY4syVcb6nDm7MqkY0mv5xOZtItg" +
            "qkTUWjqwpjSnn1B0ZhYOni8/GHuyrpKKT2VGX9eclYR+TsgRGlLCaXF6xIcmNcea/QjAze4STdzRw6lIbQPBf6WNKB5T+IPTdjKx" +
            "JDBVDA1vJUf3blTgtrferB07ICr1699LBzOFs9jaaNl8da3MoBAE4ruUPon8D7o2mBlYPALFSvMFH93xakLlnS7Qc5vSd9vPiJOi" +
            "a70LUS1eJ+9duOhscjciYo/5kUGjWykK/nm1eOQU6dW8xuOXv86rI6HWRIMMKpAG+wprgHlUB/OpTxC2WXYfAeCEKbduzGzh2GCg" +
            "G8Fepd0NuWZhrBbpy/zm90grcBqHFBK8gWKd2fXRo608DvIgLR3oIZ+N40moMSMiifqyKPGerid6xtUkZ5GacmpSTvibz991ZDd8" +
            "pr+vhUbU2lA0ukqk7n6G9rCUR39pHHTeAlvw5Nzi+bjWeO9aUzjTZavnCz8sQJVNOZw6iABWjrSnF4/FyhXbwEz9Vz5jM7MYyP5F" +
            "bezt0LVRxJbSXCYJNQT0VZhBNkvDXy4Dd28ZwoKS1wiMHpnJ6kO7caGLXXNCL2iXO71Yxw/NvuuxEYr/PRPlJap7MjCTfc6iBe1L" +
            "pIvi/B151EqTMZEcJZ25fvHXbfsG95Z9hKn6DlSyCrXWjed66e9BfJ9gJAgsXl3mPKNYIPBEm5xR6xQ2ARvfdAdP1QxjU9qHOyjZ" +
            "mmxnUMHzD93Q4BXcYnAetFXM3rspJ63JR7dZE4N7C01puoKPl6+zBWYyIoiZyoFbQlJ4rsUumFYa9sLRvWiwxGHHdZThiSP/pg0Z" +
            "IR8ERSuFEqeezk7lNQO4kBEQLUisOWsv/atzSVrqcjg36CY9sQCqw5LkP39vKvVx42Q0F75GjFyh2/TI+QmoZbzLtj6i0/6K7HcC" +
            "wO4Y2FeGz81ugDNf+Hagjr/SlWrGQKU68jBDFkyznmeMqE4U4M3rZKPtHOF3K4lQzoc/BouRvlH3Ywfm+PFLhoEBGywOuSb8R17q" +
            "OkJ6hWZbRDYSPpfMrxD182D9BGp4xsTWT64V6dtKD/rKxzIhncB9doDDVR1uxUl5Fs+b0IOSYkhYQam1jZU4KHwfEWGZCZigc1e3" +
            "PTOhQ61d018eBTu9CJ8xOZP7jgMXvOWqcqfLb9173oI037TY7ABMJzzyLdmwGqtTabHnImjwQFI3Cgs1cSO2/1TUhIqiGS8krNGm" +
            "kOTJuNLuwbt/shPjDS5++UaWXKRlJf6Ia+8wdeggv1pWDFkqpZS6bNxwj8h019Wc4kUpmtoYbfZNwgL0fnhw7UEanSK7ybOfCPfW" +
            "62fTz7erNMpxloyDocZ8DAuK7nVrMxx63LIKBosEpkPdkWD6bGZALunDJW2ZEz4B6iDOXtCwOiy+LRXa/uychBSltZLxOCQYAMXv" +
            "zNVdFh8O9MRCm5DYSOP78E4NrL9NEHeCSkdkmMdWW0kjwueJS/UvB6KU2XIJWfy4O66634aH5a/NfeTeajw9VCaXsaqgf2FVwY25" +
            "DzlSUOJT9v8nRiqajmgxHrQDdoUwvBKT0raIT8B5j5VXe+DIbxekWvkRWP1RRQIZKOE3gdun1K1l1zJi5vi9qOgFcxvLKdGjgHTz" +
            "P/JunmNfNkxpHTVEIakrXBDXWH7EUq9eP9QtAFOn/RtE4g0iS1W00H3jOpg4tYw09E+VCvGJWe0yNfhCvZ+osqMcfyRO00BG6NU2" +
            "yY2hhff5aFqmdHlJvHXL2bcd/GV3dt2u5nylyvpzLpKBcDPFziY+Bhqsz5uLITBjKPLr+9ESgI4EYO4e8Loq0qLkwBMrPUggilYP" +
            "pLCItq3sgiy7DgdshzH/s19reBTBGW3IbtxUAtrg80PbkZ5Bj5QYqQNqN2fnTJyqETm4uYThBZDChghyXWFQoAHMFWIflwt6VyM7" +
            "TZbWxoNc2ErNnb4X7yX13wknFns8w2/pDJNbmeq/5UXeq2lHsXH+L2Zkxyma9lEUsl1yGwXkgC2zasho5dxkQIcILpQC/w5vhH1Q" +
            "A/etS/NML3QegxAWuIVmmd3x1aekH8VaodkJvWJlqBLtz/jiJo3+tiz1mqojfsLRIGOVnqk4CvYkKRnsJZuJ502sNSdC0N5UML5O" +
            "oOp6gvK0kEN7dm5WSvyfy9txYDN4orurgVc812Gv4w87KESRST2YPoxtGHDaBl/04Njm/bzSfOteZze3HMz6QWno6dSxVcCS1gRS" +
            "irCjE4vBzhHfxEj5UzprHcaGltMMiBqdze5Hv3WlWCINMQDwUZxFMk/HWyoHcxWO+zkX4SGufzY0l3nKpgGPWXdGK2yTP7lcwwvJ" +
            "uu+1+NUsx+MFX6uGoC/opleqPGDCG4XMdE3A2vUavChMrbO6AM3KSlBnRfJttwwVoXEJMc4tEA99WXXch+Rbvrgrtk8hM42PnQTl" +
            "XqKQAUSxgYx5ataLNj3LiB5WJY4CMl2E0JvI2SkDEwri/sbec2M3VFoq0kLT6zgc/HZ46gjmFpgUVU5w9kPUenLYsMVIXPeu4Tns" +
            "gCSWMJXJf5T/k6dLB2x3uWaS+1HgGCL6rGkjuwsZfEFAfjpo/bQfn8/B6VJkb+ea7duvgvOZpYrwNPlYqEZlNbIN3RfvLm61wyCk" +
            "ez6ja/QRHUcSYe7f8SeXO8SDP5ye16kOYtGRUya9BolJvzI0PKENVtFu94X/00S7mqcrn4P753iGPdrAz+2KMEBHxqI5J39QNpD+" +
            "RkrHSOoPkd0stiAqDGKlj2kh1V9yTaZsghKc/HZg8mFZlrKg0MhY6fnevXRoVEyJo4CZEVpTQriIDtfclASvt7wCQeDzAVw7zgYL" +
            "KNSLGhcFb46rxQe5Y0vu2JU+RRWw9Hfi9pPKy6njgTGokiZwcRhq2/3m7DMtGY3B9UN1HhyuH7qzawpm1sIkfVL4TzrJfPBe3576" +
            "xAOMNcPZGzeshCNb6Ba1XRSxHQlOVWSte82X65jhKZt+Lqq08eSkST9Xh2Wd78w4v3O+ItIvE3oAJVF5CG3lZxCuaebAeuwR4IFq" +
            "k77tGUOl+lyznPXrCm7DXYQmhgsyikrxK7RPN+dTjItG/AMhFgwdosGa8G3++FZriHczHztJR9bkGMrH9wLLdWcJo0LbychjEFjC" +
            "G3REzZAsP86Ne3CYgLikEnElNZ+O3ZZMVUVvrD4wut5QoE4ElGwcWn6tlYP2njTosRoONggTUjySBbC50jmPQQ3h1caqf6fTdtBi" +
            "6rxkXk39ZS8g/zEqphe91InZWfIiFK+HBgc6X7sufDi2zOPf7h6/cqvcoSm1xOmdhfMoaHg94mb0cyMAqVGbS2G3majFgn3RV7It" +
            "5SdUAVv7YBXX+Q/PQJHY2nmXJEjvjCrF6oOdfBi1K/JQ8H1E/NgfkLYMmmeW9xzlyJtvNdNr1LfshhuIjiAd/gFFaU0/PIddwjlB" +
            "kSX6/TCKdVdger4VZi60bQIyu+ZaSbj7DQYxoJJuvLGBdL0DEX/VNK2/2khGzKgm1jhy4hpqLAjb4+72ztJkB1ND6fir4DojMxnP" +
            "pE/5N3uXo7DcCdGlAKYU9YDoQp7HbHhAfmUkSuRzxv+vL4RUYtnxcHFMKc1YCk6cyhIoO4sTWVaJR1zQYcui84VeHg5LlBCCBVV2" +
            "3yftPcC6lamYaMkE3arXX8Oyn+uNFmOhj3m5NueurA/hUj6ZF8Hv3rP0C6chxFuTUSJ3LVh1jGdDpf8LJgCPSAb3CpzAYrslbNTt" +
            "YHpVuhyI7A0TGqBtaurwx+VSzRestQHRqZFujbCv3fnVfCdE+x4YixbvgZMtLz2kRf4CMKHkESEs2cp2K5adayi+9oUuopL9JHA7" +
            "aHmJo7OqQl5mftPDl/T6inLic0uYvFzW2EqoRrY4tPXu0FbjdNrSeBBl6PxXDkGZTCCENpA1ad80XzMH66fM1xnGMlvxQLiCWgzJ" +
            "gxurudzh4N6ayF0Uvz9vYUnyxM9HOk17DyJTOQUqUJRZ+AjmxZUSrX23T47OFWOABNueA8tUsb3nssFOf1GHN5tkI588PncJrsJx" +
            "MfOGHaYp6R8PCQGcMGvsU8q4wu55hqeaFqK+xtpFuwDn/fLQtw19evufBBpCbQutw3t3+nXXMqzgEYsdFzFfmLJUHOhiT3CbUb8v" +
            "ocFLXc9cZKuPne31ZdTE44BJVWlxtJ69pCxnbn+FtTPq4ak5koqBP3zdzjxhBvM7NhXpticqOFKzlvg6hF520+WoA3gojclK38uu" +
            "9/aU3rwMla8bTUwlV+bA29EOECSw/Mh+SCMhkyKHjlY3W+v/GUBvxXIH9EHNY+Kjx/k+sQj+5CYKkbkeZtUriGApjCA0c2hZkEbw" +
            "qtal3BSmQxOXiczZmXQCarpYoNLxBYJOgx/vEi5HPRhsRDVQ2Fot"
        )
        private const val B64_TABLE_S10 = (
            "VGfFGlMJpuusB8LnbKeNe8GDKgZRIbc2UuZ0FJmODxdVT0g1DOM/LkKXgh+EDk1/5IHDv6GprxxX1Ch+tBhmQcyVRXCQ6Y+z5b0+" +
            "jDy7oPw6nGXKW040BEwrHTDaO6OK8ZPgxnd6XZJq9HbPIyxAS7beDTlWIOJeROr+JZtiuTHy2cth7h7RgKXJJNfoEu094QhcOLrT" +
            "ZLUm0qqRvhZrBW37318ZSnWJ1viaIoXYM9ADaIcTsdvHQwGd+bjVpPb6Ri9uc8SLlHGy7CcRCshvrmmWzgIQFVl9/d0LsO//Lah8" +
            "np+YooitN6vwUNwAhvd5Wlj1YMBjKfN4MnK8SUcbze7D9ZJUfeUEFLtC5NrqkIVS4GM7In5l4q6bSxJtUTdO+yA0mu9nvEXn0wBo" +
            "gDz+iBGoKrSVnvL9GD5NL0yDpKnKqjiMydFQR9j0XR/oaf+PORzZcqVTebLEG7mKNXjXjaD2ComfuMZqYR1fOsJxd3/BXEmcoZPQ" +
            "WuuWkYvw4T3SbtUDI3bzITHcEEi3o4fLzs/5MmxwsRbUrbDxmK9KVRpirOymE8WZl74rhoQt970eAo4udacpWN5GQUCi6XNWfE90" +
            "DPjbtchg5oLWP2u6DWQJ+hd74zPMNr8VByxeD8AwZidD3yQoegvNWbbdnRkFb/xEJggO7QZbgQEls1erlMcmzxZy/ZSbSvwIv4Q4" +
            "kCtF99xP5TDArv/ni/kKPMYTw0YtPan1n23psy+W14r71NjVQ3HxZDenW9b4DLT2q/4duEcs4Ds+U3fz054l0cGGAwFoXUCl6l+6" +
            "wpw/CeYkgEF2dE7bTe7dBxxWklxpZ+M1sFK2saaMGYPehfJ+qC5X2a3vKAQPfxiZyHw6WqC3OSFJejTrJ33FiCmCyeyJQlWjr8qR" +
            "7YePMoH6eVAGNppvSGF7G2bNIgARuWwxrCCqUWOyFORLYHUqGgViHjMV9KSNu+Jea8e+naGTy6IQlRLSjvCYFyMOeHDMxGoL0Ey1" +
            "H5e93+jOVFm8c9pE4VgCDWVuA6xc+lJiPSh7VipNxey8XSMWqvPp1faPWOqD28aaWt1rX9C4hDgwRphDIozfV/0EhqCX9Tv0ERwQ" +
            "qQySJi1FSkxgp+XRUDdHEnI0gGlx/+ijfDIBwI01b6SBymHrHQrBpdmC58l6x89OGDGyACfSfi5TMylZSGqF5Hkk8SsZ4mioZA/w" +
            "Pxt2c23Wm7tLzomZCBUgSfIXou1Bd9SKCchsrpMGPD5PlaYFFNoeVH2rLyH5/hr4y1HE7ja6zZaRH2bgOl6HbgLT3LXM90C0DWPY" +
            "cK0HlL+35oh4QrHDr4tbjnThdWUOoSXXvZ/eZ/uQnLPCuTkLnRPvfyz8RLCeVbbjvuTXdarjuRZbHLdyV9wXPctxM5q24ZEHhuJW" +
            "xKQpPr+n5f/4hbxTj57yJzKvNL79z1Qxcw8RGR+s52SYzgSo1vF8JfXAIFk/A1UNjjyMCxBMiizVeuv+hLT8m62AaosTOkEjUHbH" +
            "yu0i2kTGf5Oc8PsGbr2J5pBS7vRaTpUr0gmBQml70V6uYTAVeZRnWKJdjVG47IgKY9QFlmIaIQ6m27XdS2/vqfrFOWZIKpI1aINg" +
            "s9g3owFrd/OxLUkIZRRGSvaf3sN0OyTBAlyXobp43x7ZJn6yoKXpzU1tuwBfT50YzC4vKBI4HYcbQOBssDZHyeroRdBw05lDyILC" +
            "DPn3q309ECZBh64218dokTcJOUNWgTOw6PGttjF9SJjBvoLknSjz50k8tG+WNADTu1PvLVvCe/lnRk0hLsvtnvyfUHd6GXnrXxoC" +
            "g5QLJ47MO7osXOrPCqF2gKphF8hqWearBF5zJdlaTGsVubLOjOkRoqSsEo+aT3JAA4k4RUJYIzLuAb0G0PClIPLiD8ObZHBUGB0c" +
            "KuG/o2LFB35jIkt8mYbJsX8/dcAWSkRt+FVX/iRuzdFd/aZ0+osNlZKTcTqgha+cp98rCGYbszVRBey4ad632inEqDDgH+VsxtT/" +
            "jdwT47X0kAz3+6nYHoplDk7K1rwvl/Xb3T7ViFLS9mCEeEcULMUcePeekUD2ArWOMpohT/3WRe86yqT17YHzADbMGclMJzej/5Vn" +
            "47klnN2A8d7S30l7+249rVHc8ga+/KH0F7JNJuoxNFl9+dmUL9vLjAkLYldKr+BVsMiWNQPsLopLfH5E0Ufk1w0WXJhWY23pP7pY" +
            "vLushhOJ1I/4dKIkXdOn5SIOBXUSk8J2MFCqvTMrQ3A+4S13z4IjiMPmg0hfqaXAm+eNhTiL8HNaDDyQZUJrcRFsxygKG7NmO6Yq" +
            "oFtpuB7uQWp/IBAPaBQ5H/6uh7HoVGHNtJermcGoGp8Y2IT6kh0pBHJ6xs5gAdpGvxWdt9XixF5TtnnQTutSCAdvZJ0ywmTM/KO2" +
            "5ci001tyIsO9iDRtd0toEcZ0HUVYBMRD9cFOJhqmrtgG3bwSQcljmhg+CWulao+CjjeSDLiz29TS/jl7T86p2Yzsqh7372F2PeKs" +
            "n14Tq/E6H1T/dYOUXztHHHlX5FlR0IavLJ65TOCwza23x9b0G3rnum+1h3z2NvqRbqGF6O3zSAUl1VAXB5aLvtdsiTxz3+lKFJdW" +
            "8jANmKKg0Qs4m4pEgMrjNbG/Z2CEZlXPWnCoJFMID4H4fqTAGfCcTUIrUmneKpP9Ru4zmQohKXgW5twvXTEVxRDqf+v7kD+7SSMB" +
            "QPllDgItXCenlQONceGyYtouAMsofSCGtRfIgdt0OX7VEDW+dV+pE1H41IPzZeSANKbGS1zdxYedmufeMe38kEVQzVbcn602UxFt" +
            "c3t9zoUG+qxmyrSTHkeXokI7XWE3b+xe7mlyLuhOtxiJnObWnvnP4gjpcVgjQTIUpaiPQLgmpB3x/pKZZAzf64TyMIyWOCz3SbBr" +
            "4yALGbM8zANSdxv2BTrAP+8z2o7qaAG2Z/QAeENsxLnXvykNjcuYp1sEKkjwVwrhAtG6VcFjCRWR008ragd2JCiU/byhFllGo2A+" +
            "9cPYGr18u0Qc0MLHi68vD9liPS3/eq5MTUpwWn/leSKCDtJUJauIiieyErH7IargoG6blckfzeDWsXdexic3mGHH+cmzpnHDQBgB" +
            "XUbBjbhoMU5yFG3YAxe5zESfZsTwI0ujH92rMosJl7a90d47HW4Mb6CHiumJG6/q8nNk+9d+PMtK3KwaP/pRhnBakec4mqkWW/Su" +
            "g9Upqryb5UlCPnwZ4VJUXOJ/ar+CsPN5yLWyqNPCHvFN9iAAVdACEv8za5SApOjt7NoRT1OSNfeOk9K7jGl2OUGPz4Uw5rq0nQil" +
            "pw7Unj0hrQ1WhAp7/WViY4HKUHVfbFcv2/iW60PFofUcSJkuRyrZNFjAEO8VnDYkD30s4xNFBGD8BwtZKO56lf6+OiZM32cFKy3O" +
            "JXiiIgaQdIi35HafRiKtxMsarFjv1GjAexWnjB+1YJD+r7fbqVpslkOTFn1t+aXPPbnjf8aH2quEiIUTIaE0Z/cLhqhc5Kb7rk3o" +
            "F3ywa24DJ6ODznWBkdZTUTgNEPW6D+qSzG9ZtnTQESYkHosdvo1XTAbCDDk3s2XgAubh9txJ047Voi74fgeJ/b94VF8vSMmYLGoK" +
            "8OdpcRkqZLt3LZXYedKZvNkSBfP/msG9199i0aopAFZmyj8YMStLNp1yUEHpPGH8cPoBM+JEtBswJXpKVTJOY0Wk9N3rsg47l+7N" +
            "8cOb8kDFQoLeoMhHc14oIJyUOluAHOVPx+2PuJ4ECewjihSxCFJdNT7Ea5s9laX677yR7YoCK3ua5NFtNC4SMUifLUQcAV2dGqyY" +
            "F39D//eBX4TlSxiQOsNBZ1Ay/DPW29duy1Xh6oKNi6dgIhaX8IDVtfNHrrY4L2S79cYHSvKoY0YNpizazQZiHkUgDr0ACInf9nXH" +
            "4BW56ZT07p6PrUIjvuM27N4lr2+jyDf43LG0qhFcfIwJTl7P0ueONdBlKoawE03OD6tpVMH7+YhSYcLTHdmTumzo5j453T8MlgMp" +
            "8X0KUVbYoSf9mUCpxRQbcgswh3PKpB+3asBTeHAhT7+FdgRoTJxJsyayoslm4hB6WBmgPFdbdAV+/sxa1Ci46zuDd1mScSR5Dzye" +
            "QQhS/bD3XJm8N/zWIJrYcV0KeuxtCb0vT8LVVEwOFBNuV7hkdRnM2UTfVRYkv9qY5Pry9EcMj3Ml70M9GpfOHivLstTovuZl12fg" +
            "+6dhxz6RABVvXxdwRmuBYPjRqsi7nSwhBskxry2UeHcbEO2FVmINe7kFH7GlfsA54mqpgpA6tUWK2/6Sf4yzSbZmulMHY+GIP+59" +
            "ifHK5U0wXjaghARCES7SjaPBed6DaItYM9xI6oCcGFrGouOO/62hHXQ1KJ/Qzyrpt3xKUZM09TLNlVlLTgImpoZQ67SkdvMnxcTD" +
            "+dP2bPCrC4db3awiAQOuO5s4cqgjaSnnEhxAlq6DtdIUPaVEVPsCpJqq0MUSoCN7Yj4lou7bC1ItEXcOu2B02q8n/AWnk0AowHy+" +
            "yFHoavTV3rK9WH4NbwzD5OmK6njMiZEQB5i0HV+oKb/PeVyZMuUTOfKEW/nKdTiXzeC2Ssnf+IYqIV0feoIxNz+BHAnc4dOQGqvW" +
            "0cuwoX2SLpVDYzazYXGcUAj348eLjo+5ciww8VaU7fCx2O8KFVoi7KzmU4XZ1/5rxsRtt/1eQs5uNedpGJ4GAQDiqTMWPA80TLib" +
            "9YggpsKWfyv6TSRJulc7o3OMdv9VR2weT4BwJmcDn2RoOkuNGfad3VlFL7wEZkhOrUYbwUFl8xfr1IcR+CFFyqOsfcs/iLMPpxxy" +
            "wOt40gf3mcjQvM49C/Ek9HEaCp7CqFrehBih4L3M4+/idEbGUwCQbOHPO4PBnMkqj3Ab1wwJZEDE5KkS5vaxNDZfaneS3WiN9asI" +
            "PtETt3ZBQ3nsetnqMCthpWteUNQCh2WBhpG7LrTpssVJnxlg7prYHzM4SC+u/0sNbZeADhZ+TQPcEEryvx61/tu+dWKUmP2m2rC4" +
            "BbbNTmcxAa1Yf1ZMLFH6FTcmjlsGmxedZlSFI9N8V0IdLTJVKQQiw5O6jNVpXPCJqpak/JUnoiXlucevIBQ5T0f7810853uCKKCK" +
            "6N/5Y26LRO1z1m81OlJZkzzMasLyrbjrxrrdVXwszbOGOmN5RWYfyHoTS1YKyk37z0AoFKig1gjTshxPx22UFjAHZatkgYyAOZwC" +
            "tr3V2tzwN3VBwKfXguKkEPnhb3gz7KKRUB2l/zQRWvF7jZpRNUkSd1nqV1/eiKEikLdC7r7Do7nJ2PoVdOm0YbuJcvg49J9gr4vm" +
            "4/1GCyvbXhkJmIWw2WKHMn3R50QamVj8PgOWrK7fBTaVhEqOxO07v7FpbopoW8FUfqYqXQYBj/Zwqs4X/pJDTCVcZ9AknfNI4D2X" +
            "BC8ndhjo0iFTPxvLHuRx5fWeMbVHLQ9O92sADCNSKambDYN/77xs1CAOxSZzLg=="
        )
        private const val B64_TABLE_S5 = (
            "IaqEIy+hiSo9vJ4xM7eTOBmGsAcXjb0OBZCqFQubpxxR8uxrX/nhYk3k9nlD7/twad7YT2fV1UZ1yMJde8PPVMEaVLPPEVm63QxO" +
            "odMHQ6j5NmCX9z1tnuUgeoXrK3eMsUI8+79JMfKtVCbpo18r4IluCN+HZQXWlXgSzZtzH8T60T8Y9NoyEebHJQrozCgDwv0LPMz2" +
            "BjXe6xEu0OAcJ4qJV1CEglpZlp9NQpiUQEuypWN0vK5ufa6zeWaguHRvGmHviBRq4oEGd/WaCHz4kyJN26wsRtalPlvBvjBQzLdq" +
            "OYfAZDKKyXYvndJ4JJDbUhWz5Fwevu1OA6n2QAik/4xc6VWCV+RckErzR55B/k60cN1xunvQeKhmx2Ombcpq/ASBHfIPjBTgEpsP" +
            "7hmWBsQotTnKI7gw2D6vK9Y1oiJs7DnFYuc0zHD6I9d+8S7eVMAN4VrLAOhI1hfzRt0a+hy0UY0Sv1yEAKJLnw6pRpYkmGWpKpNo" +
            "oDiOf7s2hXKyVydSblksX2dLMUh8RTpFdW8LZkphAGtDcx18WH0WcVEnfzomKXQ3LztpIDQ1Yi09H1MOAhFYAwsDRRQQDU4ZGbeX" +
            "gv65nI/3q4GY7KWKleWPu7bagbC705OtrMidpqHBx8/qtsnE57/b2fCk1dL9rf/j3pLx6NOb4/XEgO3+yYlgXV7PblZTxnxLRN1y" +
            "QEnUWHFq61Z6Z+JEZ3D5Smx98BAFNoceDjuODBMslQIYIZwoKQKjJiIPqjQ/GLE6NBW4gO2OX47mg1ac+5RNkvCZRLjBunu2yrdy" +
            "pNegaarcrWDwteYX/r7rHuyj/AXiqPEMyJnSM8aS3zrUj8gh2oTFKLsm5fS1Lej9pzD/5qk78u+DCtHQjQHc2Z8cy8KRF8bLy36N" +
            "vMV1gLXXaJeu2WOap/NSuZj9WbSR70SjiuFProNbljVkVZ04bUeAL3ZJiyJ/Y7oBQG2xDEl/rBtScacWWyvOXSwlxVAlN9hHPjnT" +
            "SjcT4mkIHelkAQ/0cxoB/34TzaszucOgPrDRvSmr37YkovWHB537jAqU6ZEdj+eaEIa981vxs/hW+KHlQeOv7kzqhd9v1YvUYtyZ" +
            "yXXHl8J4zi0b4ykjEO4gMQ35Oz8G9DIVN9cNGzzaBAkhzR8HKsAWXUOLYVNIhmhBVZFzT16cemVvv0VrZLJMeXmlV3dyqF4W0IiC" +
            "GNuFiwrGkpAEzZ+ZLvy8piD3sa8y6qa0POGrvWaI4Mpog+3Dep762HSV99FepNTuUK/Z50KyzvxMucP19mBYEvhrVRvqdkIA5H1P" +
            "Cc5MbDbAR2E/0lp2JNxRey2GODBaiDM9U5ouKkiUJSdBvhQEfrAfCXeiAh5srAkTZQ=="
        )
        private const val B64_TABLE_S6 = (
            "Be50kwzgf54X8mKJHvxphCHWWKco2FOqM8pOvTrERbBNniz7RJAn9l+COuFWjDHsaaYAz2CoC8J7uhbVcrQd2JUOxEOcAM9OhxLS" +
            "WY4c2VSxNuh3uDjjeqMq/m2qJPVg3X6cK9RwlybPYooxxmyBPPlGsB/wSLsS61qmBeJUrQg+NQ8oNzsEJSwpGTIlJxI/Gg0jHBMD" +
            "KBEIETUGAR8+C3ZFV0B/S1xNZFlBWm1XSldSfXt0W3NweUBhbW5Jb2ZjrtW/+KfbtPW8yanitcei74rtk8yD45jBmPGF1pH/jtvm" +
            "peeQ76vsnfS58Yr9t/qHwp3LpMuTwKnQgd2+2Y/Ws3NDgv56TYnzYV+U5GhRn+lXe67KXnWlx0VnuNBMabPdOzPaljI90ZspL8yM" +
            "ICHHgR8L9qIWBf2vDRfguAQZ67XjozIu6q05I/G/JDT4sS85x5seGs6VFRfVhwgA3IkDDavTakai3WFLuc98XLDBd1GP60ZyhuVN" +
            "f533UGiU+VtlSJj5RUGW8khahO9fU4rkUmyg1XFlrt58frzDa3eyyGYA6KEtCeaqIBL0tzcb+rw6JNCNGS3ehhQ2zJsDP8KQDth4" +
            "SZXRdkKYymRfj8NqVIL8QGWh9U5urO5cc7vnUni2kAgR/ZkGGvCCFAfnixoM6rQwPcm9PjbEpiwr068iIN7pr4NJ4KGIRPuzlVPy" +
            "vZ5ezZevfcSZpHDfi7ln1oWyaqHf2yGo0dAss8PNO7rNxjaF5/cVjOn8GJf74Q+e9eoCeU8zmXBBOJRrUyWDYl0ujl13H61UeRSg" +
            "T2sJt0ZlAroxP2vxODFg/CMjfesqLXbmFQdHxRwJTMgHG1HfDhVa0tJ0+PLbevP/wGju6Mlm5eX2TNTG/0Lfy+RQwtztXsnRmgSg" +
            "mpMKq5eIGLaAgRa9jb48jK63MoejrCCatKUukblClEgiS5pDL1CIXjhZhlU1ZqxkFm+ibxt0sHIMfb55AQrkEEoD6htHGPgGUBH2" +
            "DV0u3Dx+J9I3czzAKmQ1ziFpnwJ1JJYMfimNHmM+hBBoM7s6WRCyNFIdqSZPCqAoRAfXci1M3nwmQcVuO1bMYDBb80oBePpECnXh" +
            "Vhdi6Fgcbw/ixfQG7M75Hf7T7hTw2OMr2unAItTizTnG/9owyPTXR5KdnE6clpFVjouGXICAi2OqsahqpLqlcbansni4rL+k2Q6f" +
            "rdcFkrbFGIW/yxOIgOEiq4nvKaaS/TSxm/M/vOypVvflp136/rVA7fe7S+DIkXrDwZ9xztqNbNnTg2fUNDm+Tz03tUImJahVLyuj" +
            "WBABknsZD5l2Ah2EYQsTj2x8SeYndUftKm5V8D1nW/swWHHKE1F/wR5KbdwJQ2PXBA=="
        )
        private const val B64_TABLE_S7 = (
            "szpuc74zYHipKHJlpCF8boceVl+KF1hUnQxKSZAFRELbch4r1nsQIMFgAj3MaQw271YmB+JfKAz1RDoR+E00GmOqjsNuo4DIebiS" +
            "1XSxnN5XjrbvWoe45E2cqvlAlaTyC+L+mwbr8JAR8OKNHPnshj/Gxrcyz8i8JdTaoSjd1KoIAbUIBQi7AxITqR4fGqcVPCWNJDEs" +
            "gy8mN5EyKz6fOWBJxVBtQMtbelvZRndS101Ubf18WWTzd05/4WpDdu9h2JFVuNWYW7PCg0muz4pHpey1bZThvGOf9qdxgvuuf4mw" +
            "2SXgvdAr66rLOfanwjf9hP0dzIn0E8ee7wHak+YP0d5Mw4XTRc2OxF7fk8lX0ZjqaPup52H1ovB657/9c+m0tgSz3bsNvdasFq/L" +
            "oR+hwIIgi/GPKYX6mDKX55U7mewO3CM1A9UtPhTOPyMZxzEoOvgbGTfxFRIg6gcPLeMJBGaUU21rnV1mfIZPe3GPQXBSsGtBX7ll" +
            "Skiid1dFq3lcZXcY/mh+FvV/ZQTocmwK41FTINJcWi7ZS0E8xEZIMs8NP2imADZmrRctdLAaJHq7ORtQijQSXoEjCUycLgBCl7Xn" +
            "+E647vZFr/XkWKL86lOBw8BijMrOaZvR3HSW2NJ/3a+IFtCmhh3HvZQAyrSaC+mLsDrkgr4x85msLP6Qoidp1i+EZN8hj3PEM5J+" +
            "zT2ZXfIXqFD7GaNH4Au+SukFtQGeX9wMl1HXG4xDyhaFTcE1umfwOLNp+y+oe+YioXXtuUbPNLRPwT+jVNMirl3dKY1i9xiAa/kT" +
            "l3DrDpp55QXRDr9s3AexZ8sco3rGFa1x5SqHQOgjiUv/OJtW8jGVXdLt9P/f5Pr0yP/o6cX25uLmyczT68DC2Pzb0MXx0t7OuqWE" +
            "p7esiqygt5ixrb6Wuo6BvIuDiLKAlJOgnZmarpYCfRRPD3QaRBhvCFkVZgZSNlksYztQImgsSzB1IUI+fmo1ZBdnPGoccCd4AX0u" +
            "dgpeEVw7UxhSMEQDQC1JCk4mBKCCcgmpjHkesp5kE7uQbzCEul49jbRVKpamSCefqENs6PIqYeH8IXb67jx78+A3WMzKBlXFxA1C" +
            "3tYQT9fYG9QwYsLZOWzJziJ+1MMrcN/gFFru7R1U5foGRvj3D0jzvHgSmrFxHJGmag6Mq2MAh4hcKraFVSS9kk42oJ9HOKu/m1kJ" +
            "spJXAqWJRR+ogEsUi79hJYa2by6RrX0znKRzONfTKVHa2idazcE1R8DIO0zj9xF97v4fdvnlDWv07ANgbwu5uWICt7J1GaWveBCr" +
            "pFsvgZVWJo+eQT2dg0w0k4gHQ8nhCkrH6h1R1fcQWNv8M2fxzT5u/8Ypde3bJHzj0A=="
        )
        private const val B64_TABLE_S8 = (
            "tEab8L9Lkv6iXInsqVGA4phyv8iTf7bGjmit1IVlpNrsLtOA5yPajvo0wZzxOciSwBr3uMsX/rbWAOWk3Q3sqgSWCxAPmwIeEowZ" +
            "DBmBEAIooi8oI68mJj64PTQ1tTQ6XP5DYFfzSm5K5FF8QelYcnDKZ1h7x25WZtB1RG3dfErP/aArxPCpJdnnsjfS6rs548mEE+jE" +
            "jR3105YP/t6fAZeV6FucmOFVgY/6R4qC80m7ocxjsKzFba273n+mttdxfy0wy3QgOcVpNyLXYjor2VMZFPNYFB39RQMG704OD+En" +
            "RXi7LEhxtTFfaqc6UmOpC3FcgwB8VY0da06fFmZHkUIr7V1JJuRTVDH/QV889k9uH8llZRLAa3gF23lzCNJ3GkOlLRFOrCMMWbcx" +
            "B1S+PzZ3gRU9eogbIG2TCStgmgfy+329+fZ0s+Thb6Hv7Gav3s9ZhdXCUIvI1UuZw9hCl6qTNc2hnjzDvIkn0beELt+GpxH1jaoY" +
            "+5C9A+mbsArnOZDWhjKd34gvisSaJIfNlBWk8r4eqfuwA77gogiz6axh+J72avWX+HfijOp874XkTcy6zkbBs8Bb1qjSUNuh3IlA" +
            "RmaCTU9on1pUepRXXXSldGJernlrULNucEK4Y3lM0SgOFtolBxjHMhwKzD8VBP0cKi72ESMg6wY4MuALMTxDnHexSJF+v1WGZa1e" +
            "i2yjb6hTiWSlWod5skGVcr9Imxv0P8EQ+TbPDe4t3QbjJNM3wBv5PM0S9yHaCeUq1wDr80znUfhB7l/lVvVN7lv8Q994w2nUdcpn" +
            "yWLRdcJv2HurJK8hoCmmL70+vT22M7QzhxCLGYwdgheRCpkFmgeQCzgnTGozKkVkLj1ediUwV3gUE2hSHx5hXAIJek4JBHNAYE8E" +
            "GmtCDRR2VRYGfVgfCEx7ICJHdiksWmEyPlFsOzCI99yKg/rVhJ7tzpaV4MeYpMP4sq/O8byy2equudTjoNCflPrbkp30xoWG5s2I" +
            "j+j8q7DC96a5zOqxot7hvKvQtfEBHL78CBKj6xMAqOYaDpnFJSSSyCwqj983OITSPjbtmUls5pRAYvuDW3DwjlJ+wa1tVMqgZFrX" +
            "t39I3Lp2RgUhkfwOLJjyEzuD4Bg2iu4pFbXEIhi8yj8Pp9g0Aq7WXUnZjFZE0IJLU8uQQF7CnnF9/bR6cPS6Z2fvqGxq5qbOSjrH" +
            "xUczydhQKNvTXSHV4n4e/+lzF/H0ZAzj/2kF7ZYicredL3u5gDhgq4s1aaW6FlaPsRtfgawMRJOnAU2dfpqqJ3WXoylogLg7Y42x" +
            "NVKujh9Zo4cRRLScA0+5lQ0m8uJXLf/rWTDo8Es75flFCsbGbwHLz2Ec3NRzF9HdfQ=="
        )
        private const val B64_TABLE_S9 = (
            "fLpvASwGtzQiDsZAcrIedYLEbYfSeLWy3HDExozMHPOkqKkF9BRxMPocAESqoNhxWtargwpqc7YEYgLCVN7a9yhU+j546CILduBT" +
            "fyZci0rWKvi4hpYgjYieUfnYIonM8EY8OqD65A+u8pV7/k5NTg44PrxehOaJUIyX/QAwT8hhP94IMYMGPT+Ld0lvN698n0Hcjs/9" +
            "BLvB9XXPkUmt+rktGAzpkcA555mxTbclaXhHUxqKF+/Cvxnns8tJW2v+NdFLN2VtkwJrZeJ2O9k6Q8uvSbGbE5GElRvg8MWnOMXt" +
            "w40zvX9VBrN3JHLjy/xHE72PtUMBV4BNCSb0HbX+wQirktlYF0rsVh87mAaj46321ZBfpmlIaqhhOR743eEr0LlU3YAFjOiODf2c" +
            "3rElqS7HVlt+e45ucHP/GiDPJy9cRQfmDPnf0wLxrqdSTXaSojsFYPKH3VX8j6whrDN0FIRXweLU6xnX2uNoo4pfsJZ6KcNkKpUb" +
            "USSdaiV0IbIQFS4j0EWS++VLmoqRGyZSpOtQIVa77PljteSIF+VYUCLNPOXUnYA94ZOITJXDNJSgM0LnUmP+P2dt9k4TPUqWJkHA" +
            "tu8RfG7aH3Qfrk/Ix5u/vrRp7wJsXOEKHSixtsUdmdJw68luqN7HZtmql9oBn2escm03EKpYORjbLGmkAxnsXYUcvOFdKbLpLF3i" +
            "VfRoEiOHmkKfX69Mly7bHCv27jRPQxhk85stavvqWTpHMmzKMUGemo2Zq5SF6N/EOTDquLMQI+gPyBbmB7litrthV0bNEqUWccqQ" +
            "GHm75EjFY9FgodYnMB0OEj4Vf2ZuqadTnt/Uoc5jDJTAa33gkNel1fHYNBWhZOwgr2ydVP/QRWEPpjaTXxruplESn9IBrkfnKcry" +
            "EXl2KiR3fltQJ8KDZde08JeHCCiiiQBZ1tm8geOlNqEq9Yp5H/uCCGurPtBeW0ijrAv0e5kF/ArtVUDS2H0kZy4tmL8bI5DOb3Ms" +
            "FlqDWmWo0+a9nd3uzOmNUhTcmEx4xMjwoPHG+NGFlkQJsGYyekI2jqJ3OIbTA2g6CzZAXr7AEOJm9R7qF4FOVs+0viC8Ru6cZHPg" +
            "lBUHsCjNMsyi7fucHjXOkhZEusKqnI8y3O99YmA3SGxoRjw81J4JFLAr/0QM88pKBIK+Grhai+rOKXm6cvFMtHqAOOTGWA2FycnN" +
            "1XUR+Nt9YIyLwbi5e7fLSysLE34lA2IKdb+6P13bD8kNZ9f8A2+miFPTfr2jpQ1P8xnVev0RpA6trXw70Sdc8oGbhMePk/Wz3y8t" +
            "hi9ZXnR/5YZBce33NSFRLwAJNZr2WYlCw1eBM7cHPeuC90uYcKf3QEWp/zEx+UPpBM29gn1xZbcteRTDI8XM9nOzvwSDD2cx0wcW" +
            "Rd27znCN33uGpWOjs/Vr0sf71wryq6F5AFsdoTULFdBBBakIdFUjKL0pn/CIeZeB/HcrWcknXSo71+HyDofpg3qJVVtP2THuufGN" +
            "NoyhhUf4rzmfzf9P7D8P8zQKX/tFflFHnUsBSAyLYPTUvjD8pco+QH3/bjYODZ6K1jjOgqdMwD5/eZBayo+45hK66O5jzuZSu/u2" +
            "JMgJRpgQPBaQYUgYLLl9SKaZtDQaQYFkEjD1aq7owDrYmzLKZEMHmmwyc5TQ6kbEtF+w7AiHhbwA9vGyvC7E4spdNhJ2hQNCfvR3" +
            "TMIsQhzcQFoJYJhvWWjpG1fUMS4HokLc9x6a6acW652pqjOo+c6GXtFyXmuBei8fj8b3Kt+whNgvDFztfwQtmXG49awhMtVlXY4N" +
            "UA2GfCQDOqQRU0zX46PwD9bz+H6i/USml60gE2GFnMtU1ZS6INsoYhWLXhHne+LJ0ivquKYlVmCTdVnxUxTlKWZE7VgSSlGAJxon" +
            "89XqmyvgupNalLQvgqHkSzdXzPfvYpz/nhaSQ0YjwjU10TKJ7eRigZyQbD1EpTy3ZGxAC7xZEAPNLR6/FRhOyWbqvnW+3+59z6vg" +
            "wReesKWiaJgZel3IEQspxq3THJbboO5mZ3jbNm8JrzjT0ZpoKlef7ZaPqr2e/t6zIibr41RVGRPojSxD4PxYTVwkbR04kZs1hEmu" +
            "ZYw42msw4O87RpMdy/pLKJvyOlyVTuJpxcTCoLl4GpXpcGvh58yz1Le6wCZHBhgTFw5pZxmysVJJ1gSkYWrckTFireU/3nXQb6gG" +
            "Ip8U3hfPHK9jwaB3VpGv5pbwEz6joBtP166nl+L+0eQQDm08JV5lTVFQ2ZVkAL0gkigB+Kd4CYnTdrVR5ibDIhTWf/ohhneLVYjL" +
            "U2DYQXOppP2rnPT12uj6SQLdqj9xL1qDqRoKi9huBDcAW1RTta18722YLOcc7CJbxNlyLbcrgpFvHtKZHmrcJcZfjDuqR5mHcnLJ" +
            "jwMGxzPbM5dFqMFn+XD0N/EBgDlN2bVpKWxDQZW0dhGdxQIfIR03T1duxb/rtvDv48eE4V8fsbHVP3jNaedNnWGWOZPdTgzDqz3+" +
            "Mxfly2MflL9to0yKPcf5fBV7IUlFc1A9S8+ICBu5+/rrBSPPuw1Su7Wxio7lvhtOhALDe9QKsg/atmo6isAZyHp8wf0qdLCJJMho" +
            "vHSs3UpcEAV/DBh0CwKkrD5S0t/Mom4H+fJmdo382q64rFCOcdDsVkSA5Ccwjlj/Bd4ujPcuklTCfpoltnAm/YMgQkh1CP6QQFj2" +
            "4TRWSjkBBjxK8/aAksamiOOyqDQ7h/jXjWPdD7gzYX7MPWmm+W3V1Qudow0+zR98SsMXpH+TqxGJu8/JvOtzuMjle2D9tccTD0Wx" +
            "yzoVDbpOGwVie0u5QrI3M5qHZ4/r82mHM8Y5O0A0yU2YAZnx6XWX+TFAx0WEtu8hXIO/nS33sZX1wuEphjARX14FQeMvcU/r90Qf" +
            "V2aEfli+sS7kz8Ug7BfwcFBkAoAmvDfQms1D3pIVdo4uoICmSni19vYJwfj+0fSoQqIGWDR6MwiIC0cGgNNyVjzzuyq2K456Clr6" +
            "dAKCzyS+8T3UyCkIhHRYfIp8gEnawDW/8qTtiqIYnP6sEETL/Kw3OQza7wxcZp54Um5GTQLSKlUXzPJgR3CDFEl4WyEZxCjT6bLw" +
            "5rkOgZK3Blmn57rsUc/eNGSfYkUQkWqdJcHW7tcxoDbiYRxHlm8Un6M/qL9qQyJnXxOeFisdls4eTSq97L1cZdnt4BSt4+jMmLNU" +
            "eW6bMKFby4zQL8WECBqVOHvoZU6j3TXy0qk7+gqca0abXApJQ2la9TIdVP3qKARBmdr0N0HvpIswm6qD6K76P11Y0luFbYLn9BmM" +
            "7yws3FNf3iwlh+t8mfafcpEuqiItDmNep9ZWDhunIgATfxdQrwzloNnU0PBlpaT+bX2RrtHIZ4a1EFLWCWEm2AG5E4i9yuF4yxLU" +
            "KHdjoCZ/u5V2wz2Q8zrlpaOGlNGtjkzk/TI/Fg1E5yNd+JZXU/BOYgNM+5QrKCOhe5RS1XWciuAlIPkS1VYhJ4XqUFOL4ohm216o" +
            "r6fUcJr3aAHu+WDZ26ncqilZqnIcCRYDaAce211Xom6rf8a2ni96x+ohch/fcc5sLYG4tBjRBMVs3wwdWY+wjJnuv1SsvgMl2LAL" +
            "/e3gt44fEMFWKkB9J15Odf9rHslKnTatkqhmEePcaBk76TilSBvI05AumG/hWpZnOW/G2xmmulHBk+rtsOfk5WjStFkbIEQvwxUU" +
            "k7JhGptqVEon36JiQweXMv924zz3rtZsS90knD0FEcyBdGXCiaxQkjXASIcrGH3Xl2kJ2Z+xPIkjws55VRr7Kelrjyfhs7p3XQZM" +
            "XzneeQ+Frw0BjXc4UTEEyqFH3P/x+62L//N1vq9PVXfTxY1Cg3n8No1xJAPdzVfxLbuPxH0H/rBzDyaFI7OTcwvXS0ZbazoyVWPi" +
            "BwXfkfX1qUnApRU4tKsd4IH7oXFBmq6pdMoS2ADEGgA1lKZzx2TQq/I0bNqGOmQCs2rYt0VCvG9wEgAeBBwIxjFMtLXDvMJt9ux+" +
            "HILidsS3ssrkfs5APEue/E0/kPSVCsBI5vgwPj7NYIJPuW6Kl4w+NiJ6FlL6T0buiztI5lMOGFog/Ogs+Mm4kIm9tphRiOYkBSrk" +
            "kDB6WEhEdFA5cSTs4YPUmpK2hCZKwoouO/fakuMB8vZWNKJKjkCsQv91/P4nhwyIVLJcNIzGUjz98wKAJTp+CgUPLrbdeyC+rE5w" +
            "AnS8gHQHidDI3/3ewK7Ijnx2PqYYwwv2pBt/+KxqSqgQsrhYZsGNCNoZ+QbSaMxWbrAMN2EhOWfd+U1p1Yh4OWlQiskfI7+Zo/vL" +
            "l6uK/scXUgjvc+c9v88/SbHHTnzhe5aOEQ3lu0GxPc9PuUz6HwWUM2OPtAYzM2xyPTsdR22HxbWd8baAzU1u9MNFH8GT+cc3u51y" +
            "AushqnblKdtDtZUDsUXjcIQVX6jwG1fZxUvrAd1e9W3oDkm1nABBxKlQ/RxboItvbvA3txr+P8YvroMe2Ybnq+zWW3OY2FMCrYjv" +
            "2l94malqKCVxHiYtACt2kdjiChv411qnIKNUr1GWBBOJZPRl+lGk2SIlqtFTEPpti+bSCT7TgrXmp4y9l5LcAU9gLHc8VXzL5CFy" +
            "w5UUIn9N1ENw3OETzASVHcR1oE14rVK9Dt5n7bIGE+O6dyazBq/Qm2Ia5cvewpHF1rOklWprVmUcGGM1oMAXO6ixImsUaesXnkne" +
            "RyKRqkkq4J8Zljht6eBLWLlckyy3VOIZ5+g678+Mj9qfMFeukTgmm8GE/mkx8o1cYU5VKG9GJB0/+vwYugN6Leq/olnkt9NstAsL" +
            "nkR9eKsUwaDfGsnR6kp1CRxiEbwpMq1kXTylFWhsGc2anG++r8zTZtvC2xfukmfPJ+7t7xK+UTdmsFlGU+DlnqEQk+2UQC814E4n" +
            "RNUem5wjNv8pFmZD8WJoS4BXOPdYpciBK5CYPfPkljWC0caJWhGnhssk9zoTUPkyYmWpjrqXWfjJoglEEdYHTGDjV/C4FX+UDSAv" +
            "KNVUISCkYXGcfJOB6g+m0VbX0t9epueP4n4u82heG6PUhm+t3Pda/WAvqA0WXJ1dqoTpU6L13AMeLSorepgfe8ZAa3XOMV4lcums" +
            "1QSamYW4Qu2LsDPY2wzrwM4Sh/Werl+BkKYutMAa9kYwbIVzYNBdB27YLDI+ZPTEFgBB8Ua8mYVItOiwGAgwQuh+Q3e4wpsDtsrq" +
            "NuZ2Mv+a/BLKykDKvsRIu4uU9GN5ZIIQTDQ+yDg6NrkNaoph+0Lu1M4SUgy6HFp9j0zmpX28kNZI7CwOPOIkfwmymKfJ05c2/IMr" +
            "7oiNI5+93Z9HTy3pNHp9VewOc12dOyPhRc0LhfD4WzkojFUxWbkFjYFL9fvyfqVHKgqrT1s/+/OD9od5o8PXxXu32c0Kgolx0nB5" +
            "B6FFKbt5MSezCAR3D9DyX2tlxw/XvbMB38yGUWMUdKEVZ0Hxqb81/6HOAK8dFg=="
        )

        private fun b64Bytes(s: String): ByteArray = Base64.getDecoder().decode(s)

        private fun b64Ints(s: String): IntArray {
            val raw = Base64.getDecoder().decode(s)
            val buf = ByteBuffer.wrap(raw).order(ByteOrder.BIG_ENDIAN).asIntBuffer()
            return IntArray(buf.remaining()).also { buf.get(it) }
        }

        private val DEFAULT_SAP: ByteArray by lazy { b64Bytes(B64_DEFAULT_SAP) }
        private val STATIC_SOURCE_1: ByteArray by lazy { b64Bytes(B64_STATIC_SOURCE_1) }
        private val STATIC_SOURCE_2: ByteArray by lazy { b64Bytes(B64_STATIC_SOURCE_2) }
        private val INITIAL_SESSION_KEY: ByteArray by lazy { b64Bytes(B64_INITIAL_SESSION_KEY) }
        private val INDEX_MANGLE: ByteArray by lazy { b64Bytes(B64_INDEX_MANGLE) }
        private val Z_KEY: ByteArray by lazy { b64Bytes(B64_Z_KEY) }
        private val X_KEY: ByteArray by lazy { b64Bytes(B64_X_KEY) }
        private val T_KEY: ByteArray by lazy { b64Bytes(B64_T_KEY) }
        private val TABLE_S1: ByteArray by lazy { b64Bytes(B64_TABLE_S1) }
        private val TABLE_S2: ByteArray by lazy { b64Bytes(B64_TABLE_S2) }
        private val TABLE_S3: ByteArray by lazy { b64Bytes(B64_TABLE_S3) }
        private val TABLE_S4: ByteArray by lazy { b64Bytes(B64_TABLE_S4) }
        private val TABLE_S10: ByteArray by lazy { b64Bytes(B64_TABLE_S10) }
        private val TABLE_S5: IntArray by lazy { b64Ints(B64_TABLE_S5) }
        private val TABLE_S6: IntArray by lazy { b64Ints(B64_TABLE_S6) }
        private val TABLE_S7: IntArray by lazy { b64Ints(B64_TABLE_S7) }
        private val TABLE_S8: IntArray by lazy { b64Ints(B64_TABLE_S8) }
        private val TABLE_S9: IntArray by lazy { b64Ints(B64_TABLE_S9) }

        private val MESSAGE_KEY: Array<ByteArray> by lazy {
            val all = b64Bytes(B64_MESSAGE_KEY)
            Array(4) { m -> all.copyOfRange(m * 144, (m + 1) * 144) }
        }

        private val MESSAGE_IV: Array<ByteArray> by lazy {
            val all = b64Bytes(B64_MESSAGE_IV)
            Array(4) { m -> all.copyOfRange(m * 16, (m + 1) * 16) }
        }
    }
}
