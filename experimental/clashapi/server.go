package clashapi

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/sagernet/cors"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/urltest"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/experimental"
	"github.com/sagernet/sing-box/experimental/clashapi/trafficontrol"
	"github.com/sagernet/sing-box/experimental/clashmode"
	"github.com/sagernet/sing-box/hiddify/redact" //H
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	tun "github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/cleanup"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/json"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/observable"
	"github.com/sagernet/sing/service"
	"github.com/sagernet/sing/service/filemanager"
	"github.com/sagernet/ws"
	"github.com/sagernet/ws/wsutil"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/render"
)

func init() {
	experimental.RegisterClashServerConstructor(NewServer)
}

var _ adapter.LifecycleService = (*Server)(nil)

type Server struct {
	ctx            context.Context
	network        adapter.NetworkManager
	router         adapter.Router
	dnsRouter      adapter.DNSRouter
	outbound       adapter.OutboundManager
	logger         log.Logger
	httpServer     *http.Server
	trafficManager *trafficontrol.Manager
	urlTestHistory *urltest.HistoryStorage
	clashMode      *clashmode.Manager
	logDebug       bool
	cleaner        *cleanup.Cleaner

	externalController       bool
	externalUI               string
	externalUIDownloadURL    string
	externalUIDownloadDetour string
	externalUIAccess         sync.Mutex
}

func NewServer(ctx context.Context, logFactory log.ObservableFactory, options option.ClashAPIOptions) (adapter.ClashServer, error) {
	trafficManager := service.PtrFromContext[trafficontrol.Manager](ctx)
	if trafficManager == nil {
		return nil, E.New("missing traffic manager")
	}
	clashMode := service.PtrFromContext[clashmode.Manager](ctx)
	if clashMode == nil {
		return nil, E.New("missing clash mode manager")
	}
	chiRouter := chi.NewRouter()
	s := &Server{
		ctx:       ctx,
		network:   service.FromContext[adapter.NetworkManager](ctx),
		router:    service.FromContext[adapter.Router](ctx),
		dnsRouter: service.FromContext[adapter.DNSRouter](ctx),
		outbound:  service.FromContext[adapter.OutboundManager](ctx),
		logger:    logFactory.NewLogger("clash-api"),
		httpServer: &http.Server{
			Addr:    options.ExternalController,
			Handler: chiRouter,

			BaseContext: func(net.Listener) context.Context { return ctx }, //H a group's delay test sees the core's certificate store and clock
		},
		trafficManager:        trafficManager,
		clashMode:             clashMode,
		logDebug:              logFactory.Level() >= log.LevelDebug,
		externalController:    options.ExternalController != "",
		externalUIDownloadURL: options.ExternalUIDownloadURL,
		cleaner:               cleanup.Add(trafficManager.Clear),
	}
	err := adapter.BindOutboundReference(ctx, options.ExternalUIDownloadDetour, &s.externalUIDownloadDetour)
	if err != nil {
		return nil, err
	}
	s.urlTestHistory = service.PtrFromContext[urltest.HistoryStorage](ctx)
	if s.urlTestHistory == nil {
		s.urlTestHistory = urltest.NewHistoryStorage()
	}
	//goland:noinspection GoDeprecation
	//nolint:staticcheck
	if options.StoreMode || options.StoreSelected || options.StoreFakeIP || options.CacheFile != "" || options.CacheID != "" {
		return nil, E.New("cache_file and related fields in Clash API is deprecated in sing-box 1.8.0, use experimental.cache_file instead.")
	}
	allowedOrigins := options.AccessControlAllowOrigin
	if len(allowedOrigins) == 0 {
		allowedOrigins = []string{"*"}
	}
	cors := cors.New(cors.Options{
		AllowedOrigins:      allowedOrigins,
		AllowedMethods:      []string{"GET", "POST", "PUT", "PATCH", "DELETE"},
		AllowedHeaders:      []string{"Content-Type", "Authorization"},
		AllowPrivateNetwork: options.AccessControlAllowPrivateNetwork,
		MaxAge:              300,
	})
	chiRouter.Use(cors.Handler, webSocketOrigin)
	chiRouter.Group(func(r chi.Router) {
		r.Use(authentication(options.Secret))
		r.Get("/", hello(options.ExternalUI != ""))
		r.Get("/logs", getLogs(s.ctx, logFactory))
		r.Get("/traffic", traffic(s.ctx, trafficManager))
		r.Get("/version", version)
		r.Mount("/configs", configRouter(s, logFactory))
		r.Mount("/proxies", proxyRouter(s, s.router))
		r.Mount("/rules", ruleRouter(s.router))
		r.Mount("/connections", connectionRouter(s.ctx, s.network, trafficManager))
		r.Mount("/providers/proxies", proxyProviderRouter())
		r.Mount("/providers/rules", ruleProviderRouter())
		r.Mount("/script", scriptRouter())
		r.Mount("/profile", profileRouter())
		r.Mount("/cache", cacheRouter(ctx))
		r.Mount("/dns", dnsRouter(s.dnsRouter))

		s.setupMetaAPI(r)
	})
	if options.ExternalUI != "" {
		s.externalUI = filemanager.BasePath(ctx, os.ExpandEnv(options.ExternalUI))
		_, err := filemanager.ReadDir(ctx, s.externalUI)
		if err != nil && !os.IsNotExist(err) {
			return nil, E.Cause(err, "read external UI directory")
		}
		chiRouter.Group(func(r chi.Router) {
			r.Get("/ui", http.RedirectHandler("/ui/", http.StatusMovedPermanently).ServeHTTP)
			r.Handle("/ui/*", http.StripPrefix("/ui/", http.FileServer(Dir(s.externalUI))))
		})
	}
	return s, nil
}

func (s *Server) Name() string {
	return "clash server"
}

func (s *Server) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if stage == adapter.StartStateInitialize {
		// H: the hiddify clash server owns its traffic manager and URL test history
		scope.Add(func() error {
			return common.Close(s.trafficManager, s.urlTestHistory, common.PtrOrNil(s.cleaner))
		})
	}
	if stage != adapter.StartStateStarted {
		return nil
	}
	if s.externalController {
		s.checkAndDownloadExternalUI(scope.Context())
		var (
			listener net.Listener
			err      error
		)
		for range 3 {
			listener, err = net.Listen(M.NetworkFromNetAddr(N.NetworkTCP, M.ParseSocksaddr(s.httpServer.Addr).Addr), s.httpServer.Addr)
			if runtime.GOOS == "android" && errors.Is(err, syscall.EADDRINUSE) {
				time.Sleep(100 * time.Millisecond)
				continue
			}
			break
		}
		if err != nil {
			return E.Cause(err, "external controller listen error")
		}
		scope.Add(s.httpServer.Close)
		s.logger.Info("restful api listening at ", listener.Addr())
		go func() {
			err = s.httpServer.Serve(listener)
			if err != nil && !errors.Is(err, http.ErrServerClosed) {
				s.logger.Error("external controller serve error: ", err)
			}
		}()
	}
	return nil
}

func (s *Server) Mode() string {
	return s.clashMode.Mode()
}

func (s *Server) ModeList() []string {
	return s.clashMode.ModeList()
}

func (s *Server) SetMode(newMode string) {
	s.clashMode.SetMode(newMode)
}

func (s *Server) SetModeUpdateHook(hook *observable.Subscriber[struct{}]) {
	s.clashMode.AddUpdateHook(hook)
}

func (s *Server) HistoryStorage() adapter.URLTestHistoryStorage {
	return s.urlTestHistory
}

func (s *Server) TrafficManager() *trafficontrol.Manager {
	return s.trafficManager
}

func (s *Server) RoutedConnection(ctx context.Context, conn net.Conn, metadata adapter.InboundContext, matchedRule adapter.Rule, matchOutbound adapter.Outbound) net.Conn {
	return trafficontrol.NewTCPTracker(conn, s.trafficManager, metadata, s.outbound, matchedRule, matchOutbound)
}

func (s *Server) RoutedPacketConnection(ctx context.Context, conn N.PacketConn, metadata adapter.InboundContext, matchedRule adapter.Rule, matchOutbound adapter.Outbound) N.PacketConn {
	return trafficontrol.NewUDPTracker(conn, s.trafficManager, metadata, s.outbound, matchedRule, matchOutbound)
}

type noopFlowTracker struct{}

func (noopFlowTracker) AttachFlow(tun.FlowHandle)     {}
func (noopFlowTracker) CountForward(int)              {}
func (noopFlowTracker) CountReverse(int)              {}
func (noopFlowTracker) FlowEstablished()              {}
func (noopFlowTracker) CloseFlow(tun.FlowCloseReason) {}

func (s *Server) RoutedFlow(ctx context.Context, metadata adapter.InboundContext, matchedRule adapter.Rule, matchOutbound adapter.Outbound) tun.FlowTracker {
	return noopFlowTracker{}
}
func webSocketOrigin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Get("Origin")
		if r.Header.Get("Upgrade") == "websocket" && origin != "" && w.Header().Get("Access-Control-Allow-Origin") == "" {
			originURL, err := url.Parse(origin)
			if err != nil || !strings.EqualFold(originURL.Host, r.Host) {
				render.Status(r, http.StatusForbidden)
				render.JSON(w, r, ErrForbidden)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func authentication(serverSecret string) func(next http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		fn := func(w http.ResponseWriter, r *http.Request) {
			if serverSecret == "" {
				next.ServeHTTP(w, r)
				return
			}

			// Browser websocket not support custom header
			if r.Header.Get("Upgrade") == "websocket" && r.URL.Query().Get("token") != "" {
				token := r.URL.Query().Get("token")
				if token != serverSecret {
					render.Status(r, http.StatusUnauthorized)
					render.JSON(w, r, ErrUnauthorized)
					return
				}
				next.ServeHTTP(w, r)
				return
			}

			header := r.Header.Get("Authorization")
			bearer, token, found := strings.Cut(header, " ")

			hasInvalidHeader := bearer != "Bearer"
			hasInvalidSecret := !found || token != serverSecret
			if hasInvalidHeader || hasInvalidSecret {
				render.Status(r, http.StatusUnauthorized)
				render.JSON(w, r, ErrUnauthorized)
				return
			}
			next.ServeHTTP(w, r)
		}
		return http.HandlerFunc(fn)
	}
}

func hello(redirect bool) func(w http.ResponseWriter, r *http.Request) {
	return func(w http.ResponseWriter, r *http.Request) {
		contentType := r.Header.Get("Content-Type")
		if !redirect || contentType == "application/json" {
			render.JSON(w, r, render.M{"hello": "clash"})
		} else {
			http.Redirect(w, r, "/ui/", http.StatusTemporaryRedirect)
		}
	}
}

type Traffic struct {
	Up   int64 `json:"up"`
	Down int64 `json:"down"`
}

func traffic(ctx context.Context, trafficManager *trafficontrol.Manager) func(w http.ResponseWriter, r *http.Request) {
	return func(w http.ResponseWriter, r *http.Request) {
		var conn net.Conn
		if r.Header.Get("Upgrade") == "websocket" {
			var err error
			conn, _, _, err = ws.UpgradeHTTP(r, w)
			if err != nil {
				return
			}
			defer conn.Close()
		}

		if conn == nil {
			w.Header().Set("Content-Type", "application/json")
			render.Status(r, http.StatusOK)
		}

		tick := time.NewTicker(time.Second)
		defer tick.Stop()
		buf := &bytes.Buffer{}
		uploadTotal, downloadTotal := trafficManager.Total()
		for {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
			}
			buf.Reset()
			uploadTotalNew, downloadTotalNew := trafficManager.Total()
			err := json.NewEncoder(buf).Encode(Traffic{
				Up:   uploadTotalNew - uploadTotal,
				Down: downloadTotalNew - downloadTotal,
			})
			if err != nil {
				break
			}
			if conn == nil {
				_, err = w.Write(buf.Bytes())
				w.(http.Flusher).Flush()
			} else {
				err = wsutil.WriteServerText(conn, buf.Bytes())
			}
			if err != nil {
				break
			}

			uploadTotal = uploadTotalNew
			downloadTotal = downloadTotalNew
		}
	}
}

type Log struct {
	Type    string `json:"type"`
	Payload string `json:"payload"`
}

func getLogs(ctx context.Context, logFactory log.ObservableFactory) func(w http.ResponseWriter, r *http.Request) {
	return func(w http.ResponseWriter, r *http.Request) {
		levelText := r.URL.Query().Get("level")
		if levelText == "" {
			levelText = "info"
		}

		level, ok := log.ParseLevel(levelText)
		if ok != nil {
			render.Status(r, http.StatusBadRequest)
			render.JSON(w, r, ErrBadRequest)
			return
		}

		subscription, done, err := logFactory.Subscribe()
		if err != nil {
			render.Status(r, http.StatusNoContent)
			return
		}
		defer logFactory.UnSubscribe(subscription)

		var conn net.Conn
		var controls chan wsutil.Message
		if r.Header.Get("Upgrade") == "websocket" {
			wsConn, rw, _, err := ws.UpgradeHTTP(r, w)
			if wsConn != nil {
				defer wsConn.Close()
			}
			if err != nil {
				return
			}
			conn = wsConn
			controls = make(chan wsutil.Message)
			go readLogFrames(r.Context(), rw.Reader, controls)
		} else {
			w.Header().Set("Content-Type", "application/json")
			render.Status(r, http.StatusOK)
		}

		buf := &bytes.Buffer{}
		var logEntry log.Entry
		for {
			select {
			case <-ctx.Done():
				return
			case <-r.Context().Done():
				return
			case <-done:
				return
			case message, open := <-controls:
				if !open || wsutil.HandleClientControlMessage(conn, message) != nil {
					return
				}
				continue
			case logEntry = <-subscription:
			}
			if logEntry.Level > level {
				continue
			}
			buf.Reset()
			err = json.NewEncoder(buf).Encode(Log{
				Type:    log.FormatLevel(logEntry.Level),
				Payload: redact.String(logEntry.Message), //H an encrypted config is not told
			})
			if err != nil {
				break
			}
			if conn == nil {
				_, err = w.Write(buf.Bytes())
				w.(http.Flusher).Flush()
			} else {
				err = wsutil.WriteServerText(conn, buf.Bytes())
			}

			if err != nil {
				break
			}
		}
	}
}

func readLogFrames(ctx context.Context, source io.Reader, controls chan<- wsutil.Message) {
	defer close(controls)
	handleControl := func(header ws.Header, reader io.Reader) error {
		payload := make([]byte, header.Length)
		_, err := io.ReadFull(reader, payload)
		if err != nil {
			return err
		}
		select {
		case controls <- wsutil.Message{OpCode: header.OpCode, Payload: payload}:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	reader := wsutil.NewServerSideReader(source)
	reader.OnIntermediate = handleControl
	for {
		header, err := reader.NextFrame()
		if err != nil {
			return
		}
		if header.OpCode.IsControl() {
			err = handleControl(header, reader)
		} else {
			err = reader.Discard()
		}
		if err != nil {
			return
		}
	}
}

func version(w http.ResponseWriter, r *http.Request) {
	render.JSON(w, r, render.M{"version": "sing-box " + C.Version, "premium": true, "meta": true})
}
