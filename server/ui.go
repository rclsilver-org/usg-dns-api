package server

import (
	_ "embed"
	"net/http"

	"github.com/gin-gonic/gin"
)

//go:embed ui/index.html
var uiPage []byte

// serveUI returns the ban console. The page uses relative paths ("bans",
// "allowlist"), so it works whatever prefix the proxy in front of it adds.
func serveUI(c *gin.Context) {
	c.Header("Cache-Control", "no-cache")
	c.Header("Content-Security-Policy", "default-src 'self'; script-src 'unsafe-inline' 'self'; style-src 'unsafe-inline'")
	c.Data(http.StatusOK, "text/html; charset=utf-8", uiPage)
}
