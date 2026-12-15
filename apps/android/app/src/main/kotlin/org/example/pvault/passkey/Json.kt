package org.example.pvault.passkey

/**
 * A small strict JSON reader (RFC 8259) for the WebAuthn options Credential Manager hands the
 * provider (`requestJson`, written by the calling app: untrusted). Pure Kotlin so the parsing runs
 * in the JVM unit tests (android.jar's `org.json` is a stub there) and needs no dependency.
 *
 * Values: `Map<String, Any?>` (objects; a repeated key is refused), `List<Any?>`, `String`,
 * `Double` (every number), `Boolean`, `null`. Limits: [MAX_LEN] characters, [MAX_DEPTH] nesting.
 * Anything malformed throws [Bad].
 */
object Json {
    const val MAX_LEN = 64 * 1024
    const val MAX_DEPTH = 32

    class Bad(what: String) : IllegalArgumentException(what)

    fun parse(text: String): Any? {
        if (text.length > MAX_LEN) throw Bad("too long")
        val p = Parser(text)
        p.ws()
        val v = p.value(0)
        p.ws()
        if (p.i != text.length) throw Bad("trailing data")
        return v
    }

    /** Parses [text] and requires an object at the top. */
    fun obj(text: String): Map<String, Any?> = parse(text) as? Map<String, Any?> ?: throw Bad("not an object")

    /** JSON string literal of [s] (quotes included). */
    fun quote(s: String): String {
        val sb = StringBuilder(s.length + 2).append('"')
        for (c in s) {
            when {
                c == '"' -> sb.append("\\\"")
                c == '\\' -> sb.append("\\\\")
                c == '\n' -> sb.append("\\n")
                c == '\r' -> sb.append("\\r")
                c == '\t' -> sb.append("\\t")
                c < ' ' || c == ' ' || c == ' ' -> sb.append("\\u%04x".format(c.code))
                else -> sb.append(c)
            }
        }
        return sb.append('"').toString()
    }

    private class Parser(val s: String) {
        var i = 0

        fun ws() {
            while (i < s.length && (s[i] == ' ' || s[i] == '\t' || s[i] == '\n' || s[i] == '\r')) i++
        }

        fun value(depth: Int): Any? {
            if (depth > MAX_DEPTH) throw Bad("too deep")
            if (i >= s.length) throw Bad("unexpected end")
            return when (s[i]) {
                '{' -> obj(depth)
                '[' -> arr(depth)
                '"' -> str()
                't' -> lit("true", true)
                'f' -> lit("false", false)
                'n' -> lit("null", null)
                else -> num()
            }
        }

        fun lit(word: String, v: Any?): Any? {
            if (!s.startsWith(word, i)) throw Bad("bad literal")
            i += word.length
            return v
        }

        fun obj(depth: Int): Map<String, Any?> {
            i++ // {
            val m = LinkedHashMap<String, Any?>()
            ws()
            if (peek() == '}') { i++; return m }
            while (true) {
                ws()
                if (peek() != '"') throw Bad("expected a key")
                val k = str()
                ws()
                if (peek() != ':') throw Bad("expected ':'")
                i++
                ws()
                if (m.containsKey(k)) throw Bad("repeated key")
                m[k] = value(depth + 1)
                ws()
                when (peek()) {
                    ',' -> i++
                    '}' -> { i++; return m }
                    else -> throw Bad("expected ',' or '}'")
                }
            }
        }

        fun arr(depth: Int): List<Any?> {
            i++ // [
            val l = ArrayList<Any?>()
            ws()
            if (peek() == ']') { i++; return l }
            while (true) {
                ws()
                l.add(value(depth + 1))
                ws()
                when (peek()) {
                    ',' -> i++
                    ']' -> { i++; return l }
                    else -> throw Bad("expected ',' or ']'")
                }
            }
        }

        fun peek(): Char = if (i < s.length) s[i] else throw Bad("unexpected end")

        fun str(): String {
            i++ // "
            val sb = StringBuilder()
            while (true) {
                val c = peek()
                i++
                when {
                    c == '"' -> return sb.toString()
                    c == '\\' -> {
                        val e = peek()
                        i++
                        when (e) {
                            '"' -> sb.append('"')
                            '\\' -> sb.append('\\')
                            '/' -> sb.append('/')
                            'b' -> sb.append('\b')
                            'f' -> sb.append('\u000c')
                            'n' -> sb.append('\n')
                            'r' -> sb.append('\r')
                            't' -> sb.append('\t')
                            'u' -> {
                                if (i + 4 > s.length) throw Bad("bad escape")
                                val h = s.substring(i, i + 4)
                                if (!h.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }) throw Bad("bad escape")
                                sb.append(h.toInt(16).toChar())
                                i += 4
                            }
                            else -> throw Bad("bad escape")
                        }
                    }
                    c < ' ' -> throw Bad("control character in a string")
                    else -> sb.append(c)
                }
            }
        }

        fun num(): Double {
            val start = i
            if (peek() == '-') i++
            if (i < s.length && s[i] == '0') {
                i++
            } else {
                if (i >= s.length || s[i] !in '1'..'9') throw Bad("bad number")
                while (i < s.length && s[i].isAsciiDigit()) i++
            }
            if (i < s.length && s[i] == '.') {
                i++
                if (i >= s.length || !s[i].isAsciiDigit()) throw Bad("bad number")
                while (i < s.length && s[i].isAsciiDigit()) i++
            }
            if (i < s.length && (s[i] == 'e' || s[i] == 'E')) {
                i++
                if (i < s.length && (s[i] == '+' || s[i] == '-')) i++
                if (i >= s.length || !s[i].isAsciiDigit()) throw Bad("bad number")
                while (i < s.length && s[i].isAsciiDigit()) i++
            }
            return s.substring(start, i).toDouble()
        }

        private fun Char.isAsciiDigit() = this in '0'..'9'
    }
}
