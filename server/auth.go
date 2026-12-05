package server

import (
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"

	"github.com/rclsilver-org/usg-dns-api/pkg/utils"
)

func (s *Server) AuthMiddleware() gin.HandlerFunc {
	return func(ctx *gin.Context) {
		// "Bearer <token>" as Alertmanager sends it, or the bare token as the
		// existing clients do.
		token := strings.TrimPrefix(ctx.GetHeader("Authorization"), "Bearer ")

		if token == "" {
			ctx.JSON(http.StatusUnauthorized, gin.H{"error": "Token required"})
			ctx.Abort()
			return
		}

		if utils.StringHash(token) != s.db.GetMasterToken() {
			ctx.JSON(http.StatusUnauthorized, gin.H{"error": "Invalid token"})
			ctx.Abort()
			return
		}

		ctx.Next()
	}
}
