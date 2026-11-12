package main

import "github.com/gin-gonic/gin"

func main() {
	r := gin.Default()
	r.POST("/login", login)
	api := r.Group("/api", AuthRequired())
	api.GET("/projects/:id", getProject)
	r.DELETE("/api/projects/:id", deleteProject)
	r.Run()
}

func getProject(c *gin.Context) {
	p := db.First(&Project{}, c.Param("id"))
	c.JSON(200, p)
}

func deleteProject(c *gin.Context) {
	db.Delete(&Project{}, c.Param("id"))
	c.Status(204)
}
