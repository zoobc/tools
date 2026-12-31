// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci
package foundation.zoobc.zbc.cli

import foundation.zoobc.zbc.ToolError
import java.io.IOException
import java.io.PrintStream

/**
 * The terminal at standard input. The Java runtime's own console is there only when standard output is a terminal too, and
 * `zbc-cli ... > answer.json` is a common way to run a command, so stty is asked: it reads and sets the terminal at its standard
 * input. Where there is no stty (Windows) the runtime's console is taken.
 */
internal class Terminal(private val stderr: PrintStream) {
    private val lock = Any()
    private var ended = false

    /** What stty says, or null when it fails: standard input is no terminal. An IOException when the machine has no stty. */
    private fun stty(word: String): String? {
        val p = ProcessBuilder("stty", word).redirectInput(ProcessBuilder.Redirect.INHERIT).redirectError(ProcessBuilder.Redirect.DISCARD).start()
        val said = String(p.inputStream.readBytes(), Charsets.ISO_8859_1).trim()
        return if (p.waitFor() == 0) said else null
    }

    /** The runtime's console; from Java 22 on there is one without a terminal too. */
    private fun console() = System.console()?.takeIf { c -> try { c.javaClass.getMethod("isTerminal").invoke(c) as Boolean } catch (e: ReflectiveOperationException) { true } }

    fun isThere(): Boolean = try { stty("-g") != null } catch (e: IOException) { console() != null }

    /**
     * One line that is not shown while it is typed; [line] reads it from standard input. The way back is set up before the echo is
     * switched off: a run that is interrupted between the two would leave a terminal that shows nothing of what is typed.
     */
    fun hidden(prompt: String, line: () -> String?): String {
        val before = try { stty("-g") } catch (e: IOException) { null }
            ?: return String((console() ?: throw notHidden()).readPassword("%s", prompt) ?: CharArray(0))
        val back = Thread { synchronized(lock) { ended = true; stty(before) }; stderr.println(); stderr.flush() }
        Runtime.getRuntime().addShutdownHook(back)
        try {
            synchronized(lock) { if (ended || stty("-echo") == null) throw notHidden() }
            stderr.print(prompt); stderr.flush()
            return line() ?: ""
        } finally {
            val runs = try { Runtime.getRuntime().removeShutdownHook(back) } catch (e: IllegalStateException) { false }   // false: the run is ending, and the hook does it
            if (runs) { synchronized(lock) { stty(before) }; stderr.println(); stderr.flush() }
        }
    }

    private fun notHidden() = ToolError.usage("this terminal cannot hide what is typed: nothing was read; give the key through its variable or a pipe")
}
