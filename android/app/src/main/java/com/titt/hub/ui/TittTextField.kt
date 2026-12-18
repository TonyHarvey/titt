package com.titt.hub.ui

import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.interaction.collectIsFocusedAsState
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.OutlinedTextField
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusProperties
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.focus.onFocusChanged
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.dp

/**
 * A text box. On a phone it's the normal one. On TV the remote's arrows only highlight it; the keyboard opens when
 * you press OK on it, and closes again when you move away.
 */
@Composable
fun TittTextField(
    value: String,
    onValueChange: (String) -> Unit,
    modifier: Modifier = Modifier,
    label: (@Composable () -> Unit)? = null,
    placeholder: (@Composable () -> Unit)? = null,
    leadingIcon: (@Composable () -> Unit)? = null,
    trailingIcon: (@Composable () -> Unit)? = null,
    singleLine: Boolean = false,
    minLines: Int = 1,
    visualTransformation: VisualTransformation = VisualTransformation.None,
    keyboardOptions: KeyboardOptions = KeyboardOptions.Default,
) {
    if (!LocalTv.current) {
        OutlinedTextField(value, onValueChange, modifier = modifier, label = label, placeholder = placeholder, leadingIcon = leadingIcon, trailingIcon = trailingIcon,
            singleLine = singleLine, minLines = minLines, visualTransformation = visualTransformation, keyboardOptions = keyboardOptions)
        return
    }
    var editing by remember { mutableStateOf(false) }
    var hadFocus by remember { mutableStateOf(false) }
    val field = remember { FocusRequester() }
    val src = remember { MutableInteractionSource() }
    val focused by src.collectIsFocusedAsState()
    LaunchedEffect(editing) { if (editing) try { field.requestFocus() } catch (_: Exception) { } }
    Box(modifier
        .border(if (focused) 3.dp else 0.dp, if (focused) Titt.Teal else Color.Transparent, RoundedCornerShape(6.dp))
        .clickable(interactionSource = src, indication = null) { editing = true }) {
        OutlinedTextField(value, onValueChange, label = label, placeholder = placeholder, leadingIcon = leadingIcon, trailingIcon = trailingIcon,
            singleLine = singleLine, minLines = minLines, visualTransformation = visualTransformation, keyboardOptions = keyboardOptions,
            modifier = Modifier.fillMaxWidth().focusRequester(field).focusProperties { canFocus = editing }.onFocusChanged {
                if (it.isFocused) hadFocus = true
                else if (hadFocus) { hadFocus = false; editing = false }
            })
    }
}
