package main

import (
	"github.com/gin-gonic/gin"
	"github.com/ulule/limiter/v3"
)

func main() {
	r := gin.Default()
	r.POST("/login", loginLimiter, login)
	api := r.Group("/api", AuthRequired())
	api.GET("/projects/:id", getProject)
	api.DELETE("/projects/:id", deleteProject)
	r.Run()
}

func getProject(c *gin.Context) {
	p := db.Where("owner_id = ?", c.GetString("userID")).First(&Project{}, c.Param("id"))
	c.JSON(200, p)
}

func deleteProject(c *gin.Context) {
	db.Where("owner_id = ?", c.GetString("userID")).Delete(&Project{}, c.Param("id"))
	c.Status(204)
}
