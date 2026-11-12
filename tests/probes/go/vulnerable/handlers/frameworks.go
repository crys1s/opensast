package handlers

import (
	"github.com/gin-gonic/gin"
	"github.com/labstack/echo/v4"
	"gorm.io/gorm"
)

func GinUser(c *gin.Context, gdb *gorm.DB) {
	name := c.Query("name")
	var u struct{ Name string }
	gdb.Where("name = '" + name + "'").First(&u) // expect: SAST-SQLI-001
	c.Redirect(302, c.Query("back"))              // expect: SAST-REDIR-001
}

func EchoGreet(c echo.Context) error {
	return c.HTML(200, "<p>"+c.QueryParam("q")+"</p>") // expect: SAST-XSS-001
}
