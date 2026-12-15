package org.example.pvault.autofill

import android.app.assist.AssistStructure
import android.view.View
import android.view.autofill.AutofillId

/** Copies an [AssistStructure] into [NodeInfo]s (classifier input) + their [AutofillId]s. */
object StructureParser {
    data class Parsed(val nodes: List<NodeInfo>, val ids: Map<Int, AutofillId>, val packageName: String)

    fun parse(structure: AssistStructure): Parsed {
        val nodes = mutableListOf<NodeInfo>()
        val ids = mutableMapOf<Int, AutofillId>()
        fun walk(v: AssistStructure.ViewNode, parent: Int) {
            val index = nodes.size
            val attrs = v.htmlInfo?.attributes?.mapNotNull { p ->
                val k = p.first?.lowercase() ?: return@mapNotNull null
                k to (p.second ?: "")
            }?.toMap().orEmpty()
            nodes += NodeInfo(
                index = index,
                parent = parent,
                className = v.className,
                autofillHints = v.autofillHints?.toList().orEmpty(),
                inputType = v.inputType,
                autofillType = v.autofillType,
                hint = v.hint,
                idEntry = v.idEntry,
                htmlAttrs = attrs,
                htmlTag = v.htmlInfo?.tag,
                webDomain = v.webDomain,
                webScheme = v.webScheme,
                focused = v.isFocused,
                visible = v.visibility == View.VISIBLE,
            )
            v.autofillId?.let { ids[index] = it }
            for (i in 0 until v.childCount) walk(v.getChildAt(i), index)
        }
        for (w in 0 until structure.windowNodeCount) walk(structure.getWindowNodeAt(w).rootViewNode, -1)
        return Parsed(nodes, ids, structure.activityComponent?.packageName.orEmpty())
    }
}
