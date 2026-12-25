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
        val ps = conn.prepareStatement("SELECT * FROM users WHERE id = ?")
        ps.setString(1, id)
        ps.executeQuery()
        return "ok"
    }

    @GetMapping("/p")
    fun ping(req: HttpServletRequest): String {
        val host = req.getParameter("host")?.toInt() ?: 0
        Runtime.getRuntime().exec("ping -c 1 ${host}")
        return "ok"
    }

    @GetMapping("/f")
    fun file(req: HttpServletRequest): String {
        val name = req.queryString
        return File("/data/" + clean(name)).readText()
    }

    @GetMapping("/each")
    fun each(req: HttpServletRequest) {
        listOf("ls", "pwd").forEach { c ->
            Runtime.getRuntime().exec(c)
        }
    }
}
