package org.example.pvault.autofill

/**
 * A view node as the classifier sees it: plain data copied out of `AssistStructure.ViewNode`, so
 * the rules are unit-tested without a device. [index] is the node's position in the parse;
 * [parent] the index of its parent (-1 at a window root).
 */
data class NodeInfo(
    val index: Int,
    val parent: Int,
    val className: String? = null,
    val autofillHints: List<String> = emptyList(),
    /** `ViewNode.getInputType()` (android.text.InputType bits). */
    val inputType: Int = 0,
    /** Autofill type: 1 = text (View.AUTOFILL_TYPE_TEXT). Only text fields are filled. */
    val autofillType: Int = 0,
    val hint: String? = null,
    val idEntry: String? = null,
    /** HTML `<input>` attributes (browsers / WebView): `type`, `name`, `id`, `autocomplete`. */
    val htmlAttrs: Map<String, String> = emptyMap(),
    val htmlTag: String? = null,
    val webDomain: String? = null,
    val webScheme: String? = null,
    val focused: Boolean = false,
    val visible: Boolean = true,
)

enum class FieldRole { USERNAME, PASSWORD, OTP }

/** The parse of one fill request. */
data class Classified(
    val fields: Map<Int, FieldRole>,
    /** `webDomain` of the focused node or its nearest ancestor (else of any node), for the matcher. */
    val webDomain: String?,
    val webScheme: String?,
    /**
     * The focused node or an ancestor is web content: a WebView, a web domain, or an HTML node
     * (url-matching §7.2, DC-9). When false (an app context), [fields] holds no field under a
     * WebView (review P78B-4).
     */
    val inWebview: Boolean,
    val focusedIndex: Int?,
) {
    val usernames get() = fields.filterValues { it == FieldRole.USERNAME }.keys.sorted()
    val passwords get() = fields.filterValues { it == FieldRole.PASSWORD }.keys.sorted()
    val otps get() = fields.filterValues { it == FieldRole.OTP }.keys.sorted()
    val isEmpty get() = fields.isEmpty()
}

/**
 * Finds username, password and one-time-code fields. Order of evidence: the app's autofill hints,
 * then HTML `autocomplete`/`type`, then the input type, then words in hint / id / name. If a form
 * has a password but no recognised username, the nearest text field before the first password is
 * taken as the username (the common login layout).
 */
object FieldClassifier {
    // android.text.InputType
    private const val TYPE_MASK_CLASS = 0x0f
    private const val TYPE_CLASS_TEXT = 0x01
    private const val TYPE_CLASS_NUMBER = 0x02
    private const val TYPE_MASK_VARIATION = 0xff0
    private const val TEXT_VARIATION_EMAIL = 0x20
    private const val TEXT_VARIATION_PASSWORD = 0x80
    private const val TEXT_VARIATION_VISIBLE_PASSWORD = 0x90
    private const val TEXT_VARIATION_WEB_EMAIL = 0xd0
    private const val TEXT_VARIATION_WEB_PASSWORD = 0xe0
    private const val NUMBER_VARIATION_PASSWORD = 0x10
    const val AUTOFILL_TYPE_TEXT = 1

    private val USER_WORDS = listOf("user", "login", "email", "e-mail", "account", "identifier", "nick")
    private val PASS_WORDS = listOf("password", "passwd", "pass", "pwd", "haslo", "hasło", "kennwort")
    private val OTP_WORDS = listOf("otp", "one-time", "onetime", "2fa", "totp", "verification code", "authenticator")
    private val SKIP_WORDS = listOf("search", "captcha", "new-password", "confirm")

    fun classify(nodes: List<NodeInfo>): Classified {
        val byIndex = nodes.associateBy { it.index }
        fun ancestors(n: NodeInfo?): Sequence<NodeInfo> =
            generateSequence(n) { byIndex[it.parent] }
        // Web content: the node or an ancestor is a WebView, has a web domain, or is HTML (only
        // WebViews and browsers report HtmlInfo). Review P78B-4.
        val webMemo = HashMap<Int, Boolean>()
        fun isWeb(n: NodeInfo): Boolean = webMemo.getOrPut(n.index) {
            ancestors(n).any { isWebContentNode(it) }
        }

        val all = linkedMapOf<Int, FieldRole>()
        for (n in nodes) {
            if (!n.visible || n.autofillType != AUTOFILL_TYPE_TEXT) continue
            roleOf(n)?.let { all[n.index] = it }
        }
        val focused = nodes.firstOrNull { it.focused }
        val chain = ancestors(focused ?: all.keys.firstOrNull()?.let(byIndex::get)).toList()
        val domainNode = chain.firstOrNull { !it.webDomain.isNullOrEmpty() }
            ?: nodes.firstOrNull { !it.webDomain.isNullOrEmpty() }
        val inWebview = chain.any { isWebContentNode(it) }

        // An app context never fills web content: fields hosted by a WebView are dropped even when
        // it reports no domain (about:blank, data:, loadDataWithBaseURL(null, …)), so the app's
        // own login can't be written into a page (DC-9 / AutoSpill, url-matching §7.2).
        fun eligible(n: NodeInfo) = inWebview || !isWeb(n)
        val fields = linkedMapOf<Int, FieldRole>()
        for ((i, role) in all) if (eligible(byIndex.getValue(i))) fields[i] = role

        // A password with no username: the closest preceding text field is the username.
        val firstPassword = fields.entries.firstOrNull { it.value == FieldRole.PASSWORD }?.key
        if (firstPassword != null && fields.values.none { it == FieldRole.USERNAME }) {
            nodes.lastOrNull {
                it.index < firstPassword && it.visible && it.autofillType == AUTOFILL_TYPE_TEXT &&
                    it.index !in fields && !isSkipped(it) && eligible(it)
            }?.let { fields[it.index] = FieldRole.USERNAME }
        }

        return Classified(
            fields = fields,
            webDomain = domainNode?.webDomain,
            webScheme = domainNode?.webScheme,
            inWebview = inWebview,
            focusedIndex = focused?.index,
        )
    }

    /** One node (not its ancestors) is web content: a WebView, a reported web domain, or HTML. */
    fun isWebContentNode(n: NodeInfo) = isWebView(n) || !n.webDomain.isNullOrEmpty() || n.htmlTag != null

    fun isWebView(n: NodeInfo) = n.className == "android.webkit.WebView" ||
        n.className?.endsWith(".WebView") == true

    private fun words(n: NodeInfo): String = listOfNotNull(
        n.hint, n.idEntry, n.htmlAttrs["name"], n.htmlAttrs["id"], n.htmlAttrs["placeholder"],
        n.htmlAttrs["aria-label"],
    ).joinToString(" ").lowercase()

    private fun isSkipped(n: NodeInfo): Boolean {
        val w = words(n)
        return SKIP_WORDS.any { w.contains(it) }
    }

    fun roleOf(n: NodeInfo): FieldRole? {
        // 1. Autofill hints (View.AUTOFILL_HINT_* and androidx HintConstants).
        val hints = n.autofillHints.map { it.lowercase() }
        if (hints.any { it.contains("otp") || it == "onetimecode" }) return FieldRole.OTP
        if (hints.any { it == "password" || it == "currentpassword" || it == "current-password" }) return FieldRole.PASSWORD
        if (hints.any { it == "newpassword" || it == "new-password" }) return null // a sign-up/change form: no fill (no save flow yet)
        if (hints.any { it == "username" || it == "emailaddress" || it == "email" }) return FieldRole.USERNAME

        // 2. HTML attributes.
        val ac = n.htmlAttrs["autocomplete"]?.lowercase().orEmpty()
        val type = n.htmlAttrs["type"]?.lowercase().orEmpty()
        if (n.htmlTag != null && n.htmlTag.lowercase() != "input") return null
        if (type in setOf("hidden", "submit", "button", "checkbox", "radio", "search")) return null
        if (ac.contains("one-time-code")) return FieldRole.OTP
        if (ac.contains("new-password")) return null
        if (ac.contains("current-password") || type == "password") return FieldRole.PASSWORD
        if (ac.contains("username") || (ac.contains("email") && !ac.contains("new"))) return FieldRole.USERNAME

        if (isSkipped(n)) return null

        // 3. Input type.
        val cls = n.inputType and TYPE_MASK_CLASS
        val variation = n.inputType and TYPE_MASK_VARIATION
        if (cls == TYPE_CLASS_TEXT && variation in setOf(TEXT_VARIATION_PASSWORD, TEXT_VARIATION_VISIBLE_PASSWORD, TEXT_VARIATION_WEB_PASSWORD)) {
            return FieldRole.PASSWORD
        }
        if (cls == TYPE_CLASS_NUMBER && variation == NUMBER_VARIATION_PASSWORD) {
            return if (OTP_WORDS.any { words(n).contains(it) }) FieldRole.OTP else FieldRole.PASSWORD
        }

        // 4. Words.
        val w = words(n)
        if (OTP_WORDS.any { w.contains(it) }) return FieldRole.OTP
        if (PASS_WORDS.any { w.contains(it) }) return FieldRole.PASSWORD
        if (cls == TYPE_CLASS_TEXT && variation in setOf(TEXT_VARIATION_EMAIL, TEXT_VARIATION_WEB_EMAIL)) return FieldRole.USERNAME
        if (type == "email") return FieldRole.USERNAME
        if (USER_WORDS.any { w.contains(it) }) return FieldRole.USERNAME
        return null
    }
}
