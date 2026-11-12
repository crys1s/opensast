package handlers

import (
	"html"

	"github.com/gin-gonic/gin"
	"github.com/labstack/echo/v4"
	"gorm.io/gorm"
)

func GinUser(c *gin.Context, gdb *gorm.DB) {
	name := c.Query("name")
	var u struct{ Name string }
	gdb.Where("name = ?", name).First(&u)
	c.Redirect(302, "/account")
}

func EchoGreet(c echo.Context) error {
	return c.HTML(200, "<p>"+html.EscapeString(c.QueryParam("q"))+"</p>")
}
