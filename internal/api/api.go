package api

import (
	"net/http"

	"github.com/gin-gonic/gin"
)

const apiPathPrefix = "/api"

// NewRouter builds the HTTP engine: middleware first, then the health and web
// routes, then the fallback for every other path.
func NewRouter(dependencies Dependencies) *gin.Engine {
	gin.SetMode(gin.ReleaseMode)
	router := gin.New()

	if err := router.SetTrustedProxies(dependencies.TrustedProxies); err != nil {
		dependencies.Logger.Error("configure trusted proxies", "error", err)
		_ = router.SetTrustedProxies(nil)
	}

	router.Use(
		securityHeaders(),
		requestID(),
		requestLog(dependencies.Logger),
		recovery(dependencies.Logger),
	)

	health := healthHandler{
		database:     dependencies.Database,
		logger:       dependencies.Logger,
		buildVersion: dependencies.Version,
		buildCommit:  dependencies.Commit,
	}
	web := newWebHandler(dependencies.Web)

	// Gin does not answer HEAD from GET routes; without these a HEAD /readyz
	// would fall through to the web page and report ready.
	readMethods := []string{http.MethodGet, http.MethodHead}
	router.Match(readMethods, "/healthz", health.healthz)
	router.Match(readMethods, "/readyz", health.readyz)
	router.Match(readMethods, "/version", health.version)
	router.Match(readMethods, "/assets/*filepath", web.assets)

	policy := newOriginPolicy(dependencies.PublicURL, dependencies.Development, dependencies.Logger)
	authentication := authHandler{service: dependencies.Auth, logger: dependencies.Logger, policy: policy}
	users := userHandler{service: dependencies.Auth, logger: dependencies.Logger}
	account := accountHandler{service: dependencies.Auth, logger: dependencies.Logger, policy: policy}
	auditEvents := auditHandler{database: dependencies.AuditDatabase, logger: dependencies.Logger}
	recovery := recoveryHandler{database: dependencies.AuditDatabase, auth: dependencies.Auth, logger: dependencies.Logger}
	policyRoutes := policyHandler{database: dependencies.AuditDatabase, auth: dependencies.Auth, logger: dependencies.Logger}
	caseHandlers := caseHandler{service: dependencies.Cases, auth: dependencies.Auth, logger: dependencies.Logger}
	alertHandlers := alertHandler{reader: dependencies.Alerts, logger: dependencies.Logger}
	v1 := router.Group("/api/v1")
	v1.GET("/auth/providers", authentication.providers)
	v1.POST("/auth/login", authentication.login)
	v1.POST("/auth/password-reset", users.useResetToken)
	authenticated := v1.Group("",
		noStore,
		requireSameOriginForCookie(policy, dependencies.Logger),
		requireSession(dependencies.Auth, dependencies.Logger, policy),
	)
	authenticated.POST("/auth/logout", authentication.logout)
	authenticated.GET("/me", authentication.me)
	authenticated.PATCH("/me", account.updateProfile)
	authenticated.POST("/me/password", account.changePassword)
	authenticated.GET("/me/avatar", account.getAvatar)
	authenticated.PUT("/me/avatar", account.updateAvatar)
	authenticated.DELETE("/me/avatar", account.removeAvatar)
	authenticated.GET("/me/sessions", account.listSessions)
	authenticated.POST("/me/sessions/:sessionId/revoke", account.revokeSession)
	authenticated.GET("/me/login-history", account.loginHistory)

	authenticated.GET("/users", requirePermission(dependencies.Auth, dependencies.Logger, "user:read"), users.list)
	authenticated.POST("/users", requirePermission(dependencies.Auth, dependencies.Logger, "user:write"), users.create)
	authenticated.GET("/users/:userId", requirePermission(dependencies.Auth, dependencies.Logger, "user:read"), users.get)
	authenticated.PATCH("/users/:userId", requirePermission(dependencies.Auth, dependencies.Logger, "user:write"), users.update)
	authenticated.PUT("/users/:userId/on-call", requirePermission(dependencies.Auth, dependencies.Logger, "user:on_call"), users.setOnCall)
	authenticated.POST("/users/:userId/disable", requirePermission(dependencies.Auth, dependencies.Logger, "user:write"), users.disable)
	authenticated.POST("/users/:userId/enable", requirePermission(dependencies.Auth, dependencies.Logger, "user:write"), users.enable)
	authenticated.POST("/users/:userId/password-reset", requirePermission(dependencies.Auth, dependencies.Logger, "user:write", "role:assign"), users.createResetToken)
	authenticated.GET("/directory/users", requirePermission(dependencies.Auth, dependencies.Logger, "case:read"), users.directory)
	authenticated.GET("/roles", requirePermission(dependencies.Auth, dependencies.Logger, "user:read"), users.roles)
	authenticated.POST("/users/:userId/roles", requirePermission(dependencies.Auth, dependencies.Logger, "role:assign"), users.assignRole)
	authenticated.DELETE("/users/:userId/roles/:role", requirePermission(dependencies.Auth, dependencies.Logger, "role:assign"), users.removeRole)
	authenticated.GET("/audit-events", requirePermission(dependencies.Auth, dependencies.Logger, "audit:read"), auditEvents.list)
	authenticated.GET("/audit-events/:auditEventId", requirePermission(dependencies.Auth, dependencies.Logger, "audit:read"), auditEvents.get)
	authenticated.POST("/recovery/cases/:caseId",
		requirePermission(dependencies.Auth, dependencies.Logger, "case:read"), recovery.caseRead)
	authenticated.POST("/recovery/alerts/:alertId",
		requirePermission(dependencies.Auth, dependencies.Logger, "alert:read"), recovery.alertRead)
	accessPolicy := authenticated.Group("/access-policy", requireAdmin(dependencies.Auth, dependencies.Logger))
	accessPolicy.GET("", policyRoutes.get)
	accessPolicy.POST("/preview", policyRoutes.preview)
	accessPolicy.POST("/apply", policyRoutes.apply)
	accessPolicy.POST("/activate", policyRoutes.activate)
	accessPolicy.POST("/historical-mappings/preview", policyRoutes.historicalMappingPreview)
	accessPolicy.POST("/historical-mappings/apply", policyRoutes.historicalMappingApply)

	caseGroup := authenticated.Group("/cases")
	caseReads := caseGroup.Group("", requirePermission(dependencies.Auth, dependencies.Logger, "case:read"))
	caseReads.GET("", caseHandlers.list)
	caseReads.GET("/counts", caseHandlers.counts)
	caseReads.GET("/histogram", caseHandlers.histogram)
	caseReads.GET("/:caseId", caseHandlers.detail)
	caseReads.GET("/:caseId/alerts", caseHandlers.alerts)
	caseReads.GET("/:caseId/timeline", caseHandlers.timeline)
	caseGroup.PATCH("/:caseId", requirePermission(dependencies.Auth, dependencies.Logger, "case:write"), caseHandlers.assign)
	caseGroup.POST("/bulk-close", requirePermission(dependencies.Auth, dependencies.Logger, "case:close"), caseHandlers.bulkClose)
	caseGroup.POST("/:caseId/close", requirePermission(dependencies.Auth, dependencies.Logger, "case:close"), caseHandlers.close)

	alertReads := authenticated.Group("/alerts",
		requirePermission(dependencies.Auth, dependencies.Logger, "alert:read"))
	alertReads.GET("", alertHandlers.list)
	alertReads.GET("/:alertId", alertHandlers.detail)
	alertReads.GET("/:alertId/occurrences", alertHandlers.occurrences)
	alertReads.GET("/:alertId/evidence", alertHandlers.evidence)

	pipelineHandlers := newPipelineHandler(dependencies)
	detectionHandlers := newDetectionHandler(dependencies)
	authenticated.GET("/pipelines",
		requirePermission(dependencies.Auth, dependencies.Logger, "pipeline:read"), pipelineHandlers.list)
	authenticated.GET("/pipelines/:pipelineId",
		requirePermission(dependencies.Auth, dependencies.Logger, "pipeline:read"), pipelineHandlers.get)
	authenticated.POST("/pipelines/:pipelineId/runs",
		requirePermission(dependencies.Auth, dependencies.Logger, "pipeline:run"), pipelineHandlers.run)
	authenticated.GET("/detections",
		requirePermission(dependencies.Auth, dependencies.Logger, "detection:read"), detectionHandlers.list)
	authenticated.GET("/detections/:detectionId",
		requirePermission(dependencies.Auth, dependencies.Logger, "detection:read"), detectionHandlers.get)
	authenticated.GET("/detections/:detectionId/runs",
		requirePermission(dependencies.Auth, dependencies.Logger, "detection:read"), detectionHandlers.runs)
	authenticated.POST("/detections/:detectionId/runs",
		requirePermission(dependencies.Auth, dependencies.Logger, "detection:run"), detectionHandlers.run)
	authenticated.POST("/detections/:detectionId/test",
		requirePermission(dependencies.Auth, dependencies.Logger, "detection:run"), detectionHandlers.test)
	authenticated.POST("/detections/:detectionId/enable",
		requirePermission(dependencies.Auth, dependencies.Logger, "detection:write"), detectionHandlers.enable)
	authenticated.POST("/detections/:detectionId/disable",
		requirePermission(dependencies.Auth, dependencies.Logger, "detection:write"), detectionHandlers.disable)

	router.NoRoute(web.page)
	return router
}

// noStore keeps a route's responses out of browser and proxy caches.
func noStore(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	c.Next()
}
