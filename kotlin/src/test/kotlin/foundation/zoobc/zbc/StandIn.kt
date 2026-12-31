// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci
package foundation.zoobc.zbc

import java.io.BufferedInputStream
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import kotlin.concurrent.thread

/**
 * A stand-in node on this machine, on a plain socket, so that a test can also answer what no HTTP library would: a body
 * shorter than the length its header names, or one of 4 MiB and a byte.
 */
class StandIn(private val answer: (Request) -> Answer) : AutoCloseable {
    class Request(val method: String, val path: String, val body: ByteArray)

    /** [declared]: the Content-Length the header names, when it is not the body's. [headers]: more header lines, written before it. */
    class Answer(val status: Int, val body: ByteArray, val declared: Int = body.size, val headers: List<String> = emptyList()) {
        constructor(status: Int, text: String) : this(status, text.toByteArray())
        constructor(status: Int, text: String, headers: List<String>) : this(status, text.toByteArray(), headers = headers)
    }

    private val server = ServerSocket(0, 50, InetAddress.getByName("127.0.0.1"))
    val url = "http://127.0.0.1:${server.localPort}"
    /** Every request that arrived, as "METHOD /path?query". */
    val requests: MutableList<String> = java.util.Collections.synchronizedList(ArrayList())

    init {
        thread(isDaemon = true) {
            while (!server.isClosed) {
                val socket = try { server.accept() } catch (e: IOException) { break }
                thread(isDaemon = true) { try { serve(socket) } catch (e: IOException) { /* the caller hung up */ } finally { try { socket.close() } catch (e: IOException) { } } }
            }
        }
    }

    private fun line(input: BufferedInputStream): String {
        val out = ByteArrayOutputStream()
        while (true) { val c = input.read(); if (c < 0 || c == '\n'.code) break; out.write(c) }
        return String(out.toByteArray(), Charsets.ISO_8859_1).trimEnd('\r')
    }

    private fun serve(socket: Socket) {
        val input = BufferedInputStream(socket.getInputStream())
        val first = line(input).split(" ")
        if (first.size < 2) return
        var length = 0
        while (true) {
            val h = line(input)
            if (h.isEmpty()) break
            if (h.lowercase().startsWith("content-length:")) length = h.substringAfter(':').trim().toInt()
        }
        val body = input.readNBytes(length)
        requests.add("${first[0]} ${first[1]}")
        val a = answer(Request(first[0], first[1], body))
        val out = socket.getOutputStream()
        out.write("HTTP/1.1 ${a.status} X\r\nContent-Type: application/json\r\n${a.headers.joinToString("") { "$it\r\n" }}Content-Length: ${a.declared}\r\nConnection: close\r\n\r\n".toByteArray())
        out.write(a.body)
        out.flush()
    }

    override fun close() { server.close() }
}
