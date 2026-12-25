package com.example.demo

import org.springframework.web.bind.annotation.GetMapping
import org.springframework.web.bind.annotation.RequestParam
import org.springframework.web.bind.annotation.RestController
import javax.servlet.http.HttpServletRequest
import java.sql.DriverManager
import java.io.File

@RestController
class UserController {
    @GetMapping("/u")
    fun find(@RequestParam id: String): String {
        val conn = DriverManager.getConnection("jdbc:h2:mem:")
        val q = "SELECT * FROM users WHERE id = '$id'"
        conn.createStatement().executeQuery(q)   // expect: SAST-SQLI-001
        return "ok"
    }

    @GetMapping("/p")
    fun ping(req: HttpServletRequest): String {
        val host = req.getParameter("host") ?: ""
        Runtime.getRuntime().exec("ping -c 1 ${host}")   // expect: SAST-CMDI-001
        return "ok"
    }

    @GetMapping("/f")
    fun file(req: HttpServletRequest): String {
        val name = req.queryString
        return File("/data/" + clean(name)).readText()   // expect: SAST-PATH-001
    }

    @GetMapping("/each")
    fun each(req: HttpServletRequest) {
        listOf(req.getParameter("a")).forEach { c ->
            Runtime.getRuntime().exec(c)   // expect: SAST-CMDI-001
        }
    }
}
