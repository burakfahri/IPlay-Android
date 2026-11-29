package com.iplay.androidtvaudio

import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder

/**
 * Minimal binary plist (bplist00) writer.
 * Supports: integer, ASCII string, dict, array.
 * All integers stored as minimum width (1, 2, or 4 bytes).
 */
object BinaryPlist {

    /**
     * Screen-mirroring one-shot SETUP response.
     * Returns {timingPort, eventPort, streams: [{type:110, dataPort:videoPort}]}.
     * Includes streamConnectionID (random per session) — iOS 16+ requires it to initiate the video TCP connection.
     */
    fun buildScreenMirroringSetupResponse(
        timingPort: Int, eventPort: Int, videoPort: Int, streamConnectionID: Long = 0L
    ): ByteArray {
        val writer = Writer()
        // Stream dict: {type:110, dataPort:videoPort, streamConnectionID:<id>}
        val typeKeyRef    = writer.addString("type")
        val typeValRef    = writer.addInt(110)
        val dataKeyRef    = writer.addString("dataPort")
        val dataValRef    = writer.addInt(videoPort)
        val scidKeyRef    = writer.addString("streamConnectionID")
        val scidValRef    = writer.addLong(streamConnectionID)
        val streamDictRef = writer.addDict(
            listOf(typeKeyRef, dataKeyRef, scidKeyRef),
            listOf(typeValRef, dataValRef, scidValRef)
        )
        val streamsRef    = writer.addArray(listOf(streamDictRef))
        val tpKeyRef      = writer.addString("timingPort")
        val tpValRef      = writer.addInt(timingPort)
        val epKeyRef      = writer.addString("eventPort")
        val epValRef      = writer.addInt(eventPort)
        val sKeyRef       = writer.addString("streams")
        writer.rootRef    = writer.addDict(
            listOf(tpKeyRef, epKeyRef, sKeyRef),
            listOf(tpValRef, epValRef, streamsRef)
        )
        return writer.serialize()
    }

    /** Phase-1 SETUP response: reply with {eventPort, timingPort}. */
    fun buildPhase1SetupResponse(
        eventPort: Int,
        timingPort: Int = Constants.TIMING_PORT
    ): ByteArray {
        val writer = Writer()
        val epKeyRef = writer.addString("eventPort")
        val epValRef = writer.addInt(eventPort)
        val tpKeyRef = writer.addString("timingPort")
        val tpValRef = writer.addInt(timingPort)
        writer.rootRef = writer.addDict(
            listOf(epKeyRef, tpKeyRef),
            listOf(epValRef, tpValRef)
        )
        return writer.serialize()
    }

    /** Builds the binary plist response for GET /info. */
    fun buildInfoResponse(
        deviceId: String,
        deviceName: String,
        model: String = Constants.AIRPLAY_MODEL,
        srcvers: String = Constants.AIRPLAY_SRCVERS,
        pkHex: String = ""
    ): ByteArray {
        val writer = Writer()
        val keys = mutableListOf<Int>()
        val vals = mutableListOf<Int>()

        keys += writer.addString("deviceID");    vals += writer.addString(deviceId)
        // Full 64-bit features matching mDNS Constants.AIRPLAY_FEATURES "0x5A7FFEF7,0x400"
        // (bit 42 SupportsScreenMultiCodec for 4K HEVC; bits 0/4 AirPlay-video cleared — see Constants)
        keys += writer.addString("features");    vals += writer.addLong(0x4005A7FFEF7L)
        keys += writer.addString("model");       vals += writer.addString(model)
        keys += writer.addString("pi");          vals += writer.addString(AirPlayUtils.generatePairingId(deviceId))
        keys += writer.addString("srcvers");     vals += writer.addString(srcvers)
        keys += writer.addString("vv");          vals += writer.addInt(2)
        keys += writer.addString("statusFlags"); vals += writer.addInt(4)
        keys += writer.addString("deviceName");  vals += writer.addString(deviceName)
        keys += writer.addString("name");        vals += writer.addString(deviceName)

        // Display descriptor required by AirPlay 2 /info on iOS 16+
        val dKeys = listOf(
            writer.addString("features"),
            writer.addString("height"),
            writer.addString("heightPixels"),
            writer.addString("maxFPS"),
            writer.addString("overscanned"),
            writer.addString("refreshRate"),
            writer.addString("uuid"),
            writer.addString("width"),
            writer.addString("widthPixels")
        )
        val dVals = listOf(
            writer.addInt(14),
            writer.addInt(2160),
            writer.addInt(2160),
            writer.addInt(60),
            writer.addBoolean(false),
            writer.addInt(60),
            writer.addString(AirPlayUtils.generatePairingId(deviceId)),
            writer.addInt(3840),
            writer.addInt(3840)
        )
        val displayDict = writer.addDict(dKeys, dVals)
        keys += writer.addString("displays");    vals += writer.addArray(listOf(displayDict))

        // Audio formats and latencies for AirPlay 2 audio streaming (type 96)
        val af1 = writer.addDict(
            listOf(writer.addString("audioInputFormats"), writer.addString("audioOutputFormats"), writer.addString("type")),
            listOf(writer.addInt(0x03FFFFFC), writer.addInt(0x03FFFFFC), writer.addInt(100))
        )
        val af2 = writer.addDict(
            listOf(writer.addString("audioInputFormats"), writer.addString("audioOutputFormats"), writer.addString("type")),
            listOf(writer.addInt(0x03FFFFFC), writer.addInt(0x03FFFFFC), writer.addInt(101))
        )
        keys += writer.addString("audioFormats"); vals += writer.addArray(listOf(af1, af2))

        val al1 = writer.addDict(
            listOf(writer.addString("audioType"), writer.addString("inputLatencyMicros"), writer.addString("outputLatencyMicros"), writer.addString("type")),
            listOf(writer.addString("default"), writer.addInt(3000), writer.addInt(3000), writer.addInt(100))
        )
        val al2 = writer.addDict(
            listOf(writer.addString("audioType"), writer.addString("inputLatencyMicros"), writer.addString("outputLatencyMicros"), writer.addString("type")),
            listOf(writer.addString("default"), writer.addInt(3000), writer.addInt(3000), writer.addInt(101))
        )
        keys += writer.addString("audioLatencies"); vals += writer.addArray(listOf(al1, al2))

        if (pkHex.length == 64) {
            val pkBytes = pkHex.chunked(2).map { it.toInt(16).toByte() }.toByteArray()
            keys += writer.addString("pk"); vals += writer.addData(pkBytes)
        }

        writer.rootRef = writer.addDict(keys, vals)
        return writer.serialize()
    }

    /**
     * Pure Kotlin bplist00 parser.
     * Returns the root dictionary as Map<String, Any?>, or emptyMap() on error.
     */
    @Suppress("UNCHECKED_CAST")
    fun parse(data: ByteArray): Map<String, Any?> {
        return try {
            if (data.size < 40) return emptyMap()
            if (String(data, 0, 8, Charsets.US_ASCII) != "bplist00") return emptyMap()

            val trailer = data.size - 32
            val offsetIntSize = data[trailer + 6].toInt() and 0xFF
            val objectRefSize = data[trailer + 7].toInt() and 0xFF
            val numObjects = readBigEndianLong(data, trailer + 8, 8).toInt()
            val topObject = readBigEndianLong(data, trailer + 16, 8).toInt()
            val offsetTableOffset = readBigEndianLong(data, trailer + 24, 8).toInt()

            if (offsetIntSize !in 1..8 || objectRefSize !in 1..8) return emptyMap()
            if (numObjects <= 0 || topObject !in 0 until numObjects) return emptyMap()
            if (offsetTableOffset < 8 || offsetTableOffset + numObjects * offsetIntSize > trailer) return emptyMap()

            val offsets = IntArray(numObjects) { i ->
                readBigEndianLong(data, offsetTableOffset + i * offsetIntSize, offsetIntSize).toInt()
            }

            fun readCount(pos: Int, lowNibble: Int): Pair<Int, Int> {
                if (lowNibble != 0x0F) return lowNibble to (pos + 1)
                val intMarker = data[pos + 1].toInt() and 0xFF
                if ((intMarker and 0xF0) != 0x10) throw IllegalArgumentException("Expected int length")
                val intByteLen = 1 shl (intMarker and 0x0F)
                val count = readBigEndianLong(data, pos + 2, intByteLen).toInt()
                return count to (pos + 2 + intByteLen)
            }

            fun decodeObject(ref: Int): Any? {
                if (ref !in 0 until numObjects) return null
                val pos = offsets[ref]
                val marker = data[pos].toInt() and 0xFF
                val highNibble = marker and 0xF0
                val lowNibble = marker and 0x0F

                return when (highNibble) {
                    0x00 -> when (marker) {
                        0x08 -> false
                        0x09 -> true
                        else -> null
                    }
                    0x10 -> {
                        val byteLen = 1 shl lowNibble
                        readBigEndianLong(data, pos + 1, byteLen)
                    }
                    0x20 -> {
                        val byteLen = 1 shl lowNibble
                        when (byteLen) {
                            4 -> ByteBuffer.wrap(data, pos + 1, 4).order(ByteOrder.BIG_ENDIAN).float.toDouble()
                            8 -> ByteBuffer.wrap(data, pos + 1, 8).order(ByteOrder.BIG_ENDIAN).double
                            else -> null
                        }
                    }
                    0x40 -> {
                        val (count, start) = readCount(pos, lowNibble)
                        data.copyOfRange(start, start + count)
                    }
                    0x50 -> {
                        val (count, start) = readCount(pos, lowNibble)
                        String(data, start, count, Charsets.US_ASCII)
                    }
                    0x60 -> {
                        val (count, start) = readCount(pos, lowNibble)
                        String(data, start, count * 2, Charsets.UTF_16BE)
                    }
                    0xA0 -> {
                        val (count, start) = readCount(pos, lowNibble)
                        (0 until count).map { i ->
                            val elemRef = readBigEndianLong(data, start + i * objectRefSize, objectRefSize).toInt()
                            decodeObject(elemRef)
                        }
                    }
                    0xD0 -> {
                        val (count, start) = readCount(pos, lowNibble)
                        val map = LinkedHashMap<String, Any?>(count)
                        for (i in 0 until count) {
                            val keyRef = readBigEndianLong(data, start + i * objectRefSize, objectRefSize).toInt()
                            val valRef = readBigEndianLong(data, start + (count + i) * objectRefSize, objectRefSize).toInt()
                            val key = decodeObject(keyRef)?.toString() ?: continue
                            map[key] = decodeObject(valRef)
                        }
                        map
                    }
                    else -> null
                }
            }

            decodeObject(topObject) as? Map<String, Any?> ?: emptyMap()
        } catch (_: Exception) {
            emptyMap()
        }
    }

    private fun readBigEndianLong(data: ByteArray, offset: Int, size: Int): Long {
        var v = 0L
        for (i in 0 until size) {
            v = (v shl 8) or (data[offset + i].toLong() and 0xFF)
        }
        return v
    }

    /** Phase-2 SETUP response: iPhone sent streams → reply with {streams:[...]}. */
    fun buildPhase2SetupResponse(
        streams: List<Map<String, Number>>   // values may be Int or Long (e.g. streamConnectionID)
    ): ByteArray {
        val writer = Writer()

        val streamDictRefs = streams.map { s ->
            val keys = s.keys.toList()
            val keyRefs = keys.map { writer.addString(it) }
            val valRefs = keys.map { writer.addNumber(s[it]!!) }
            writer.addDict(keyRefs, valRefs)
        }

        val streamsArrayRef = writer.addArray(streamDictRefs)
        val streamsKeyRef   = writer.addString("streams")
        writer.rootRef = writer.addDict(listOf(streamsKeyRef), listOf(streamsArrayRef))

        return writer.serialize()
    }

    // ── Writer ────────────────────────────────────────────────────────────────

    private class Writer {
        var rootRef: Int = 0
        private val encodedObjects = mutableListOf<ByteArray>()

        fun addInt(value: Int): Int {
            if (value < 0) return addLong(value.toLong())
            val bytes = when {
                value <= 0xFF   -> byteArrayOf(0x10.toByte(), value.toByte())
                value <= 0xFFFF -> byteArrayOf(0x11.toByte(), (value shr 8).toByte(), value.toByte())
                else            -> {
                    val b = ByteBuffer.allocate(5).order(ByteOrder.BIG_ENDIAN)
                    b.put(0x12.toByte()); b.putInt(value); b.array()
                }
            }
            return add(bytes)
        }

        fun addLong(value: Long): Int {
            // 0x13 = integer marker with size exponent 3 → 2^3 = 8 bytes (signed 64-bit)
            val b = ByteBuffer.allocate(9).order(ByteOrder.BIG_ENDIAN)
            b.put(0x13.toByte()); b.putLong(value)
            return add(b.array())
        }

        fun addBoolean(value: Boolean): Int =
            add(byteArrayOf(if (value) 0x09 else 0x08))

        fun addData(bytes: ByteArray): Int {
            val header = if (bytes.size < 0x0F) {
                byteArrayOf((0x40 or bytes.size).toByte())
            } else {
                byteArrayOf(0x4F.toByte()) + addLengthInt(bytes.size)
            }
            return add(header + bytes)
        }

        fun addNumber(value: Number): Int = when (value) {
            is Long -> addLong(value)
            else    -> addInt(value.toInt())
        }

        fun addString(s: String): Int {
            val ascii = s.toByteArray(Charsets.US_ASCII)
            val header = when {
                ascii.size < 0x0F -> byteArrayOf((0x50 or ascii.size).toByte())
                else -> {
                    val lenBytes = addLengthInt(ascii.size)
                    byteArrayOf(0x5F.toByte()) + lenBytes
                }
            }
            return add(header + ascii)
        }

        fun addArray(refs: List<Int>): Int {
            val header = collectionHeader(0xA0, refs.size)
            val refBytes = refs.flatMap { listOf((it and 0xFF).toByte()) }.toByteArray()
            return add(header + refBytes)
        }

        fun addDict(keyRefs: List<Int>, valRefs: List<Int>): Int {
            val header = collectionHeader(0xD0, keyRefs.size)
            val allRefs = (keyRefs + valRefs).map { (it and 0xFF).toByte() }.toByteArray()
            return add(header + allRefs)
        }

        private fun collectionHeader(markerBase: Int, count: Int): ByteArray {
            return if (count < 0x0F) {
                byteArrayOf((markerBase or count).toByte())
            } else {
                byteArrayOf((markerBase or 0x0F).toByte()) + addLengthInt(count)
            }
        }

        private fun addLengthInt(n: Int): ByteArray = when {
            n <= 0xFF   -> byteArrayOf(0x10.toByte(), n.toByte())
            n <= 0xFFFF -> byteArrayOf(0x11.toByte(), (n shr 8).toByte(), n.toByte())
            else        -> {
                val b = ByteBuffer.allocate(5).order(ByteOrder.BIG_ENDIAN)
                b.put(0x12.toByte()); b.putInt(n); b.array()
            }
        }

        private fun add(bytes: ByteArray): Int {
            encodedObjects.add(bytes)
            return encodedObjects.size - 1
        }

        fun serialize(): ByteArray {
            val numObjects = encodedObjects.size
            val objectRefSize = if (numObjects <= 0xFF) 1 else 2

            // Re-encode collections with correct objectRefSize
            // (simple approach: objectRefSize=1 is always safe for < 256 objects)

            val out = ByteArrayOutputStream()
            out.write("bplist00".toByteArray(Charsets.US_ASCII))

            val offsets = IntArray(numObjects)
            for (i in 0 until numObjects) {
                offsets[i] = out.size()
                out.write(encodedObjects[i])
            }

            val offsetTableOffset = out.size()
            val offsetIntSize = if (offsetTableOffset <= 0xFF) 1
                                 else if (offsetTableOffset <= 0xFFFF) 2
                                 else 4

            for (off in offsets) {
                when (offsetIntSize) {
                    1 -> out.write(off and 0xFF)
                    2 -> { out.write((off shr 8) and 0xFF); out.write(off and 0xFF) }
                    else -> {
                        out.write((off shr 24) and 0xFF); out.write((off shr 16) and 0xFF)
                        out.write((off shr 8) and 0xFF);  out.write(off and 0xFF)
                    }
                }
            }

            // 32-byte trailer
            repeat(6) { out.write(0) }                    // padding
            out.write(offsetIntSize)                       // offsetIntSize
            out.write(objectRefSize)                       // objectRefSize
            writeLong(out, numObjects.toLong())            // numObjects
            writeLong(out, rootRef.toLong())               // topObject
            writeLong(out, offsetTableOffset.toLong())     // offsetTableOffset

            return out.toByteArray()
        }

        private fun writeLong(out: ByteArrayOutputStream, v: Long) {
            for (i in 7 downTo 0) out.write(((v shr (i * 8)) and 0xFF).toInt())
        }
    }
}
