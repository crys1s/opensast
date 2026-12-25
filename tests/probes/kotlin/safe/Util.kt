package com.example.demo

import org.apache.commons.io.FilenameUtils

fun clean(s: String?): String = FilenameUtils.getName(s ?: "")
