package main

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	hcommon "github.com/hiddify/hiddify-core/v2/hcommon"
	"github.com/hiddify/hiddify-core/v2/hcore"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

const (
	coreRevision = "aabc19ac44a7137f9f809ca781a1a086116dd999"
	speedBytes   = int64(512 * 1024)
)

type request struct {
	Config string `json:"config"`
	Stage  string `json:"stage"`
}

type result struct {
	Status               string   `json:"status"`
	LatencyMS            *int64   `json:"latency_ms"`
	ProbeLatencyMS       *int64   `json:"probe_latency_ms"`
	DownloadSpeedKBPS    *float64 `json:"download_speed_kbps"`
	Details              string   `json:"details"`
	TestCore             string   `json:"test_core"`
	CoreRevision         string   `json:"core_revision"`
	CapabilityRejection  bool     `json:"capability_rejection"`
	SkippedLinks         int32    `json:"skipped_links,omitempty"`
}

func main() {
	output := os.Stdout
	// Hiddify's parser and core contain diagnostic fmt.Printf calls. Keep stdout
	// machine-readable for the Python caller; all engine diagnostics go to stderr.
	os.Stdout = os.Stderr

	var req request
	decoder := json.NewDecoder(io.LimitReader(os.Stdin, 8<<20))
	if err := decoder.Decode(&req); err != nil {
		writeResult(output, failure("invalid bridge request: "+err.Error(), false))
		return
	}
	if strings.TrimSpace(req.Config) == "" {
		writeResult(output, failure("empty config input", false))
		return
	}
	if req.Stage == "" {
		req.Stage = "all"
	}
	if req.Stage != "all" && req.Stage != "health" && req.Stage != "speed" {
		writeResult(output, failure("invalid test stage", false))
		return
	}

	out := run(req)
	writeResult(output, out)
}

func writeResult(w io.Writer, value result) {
	_ = json.NewEncoder(w).Encode(value)
}

func failure(message string, capability bool) result {
	return result{
		Status:              "inconclusive",
		Details:             message,
		TestCore:            "hiddify-core",
		CoreRevision:        coreRevision,
		CapabilityRejection: capability,
	}
}

func run(req request) (out result) {
	started := time.Now()
	root, err := os.MkdirTemp("", "gmvpn-hiddify-core-")
	if err != nil {
		return failure("create isolated Core workspace: "+err.Error(), false)
	}
	defer os.RemoveAll(root)
	tempDir := filepath.Join(root, "tmp")
	if err := os.MkdirAll(tempDir, 0o700); err != nil {
		return failure("create Core temp directory: "+err.Error(), false)
	}

	mixedPort, err := availableLoopbackPort()
	if err != nil {
		return failure("allocate Hiddify loopback mixed port: "+err.Error(), false)
	}

	mode := hcore.SetupMode_GRPC_BACKGROUND_INSECURE
	setup := &hcore.SetupRequest{
		BasePath:   root,
		WorkingDir: root,
		TempDir:    tempDir,
		Listen:     "127.0.0.1:0",
		Mode:       mode,
		Debug:      false,
	}
	if err := hcore.Setup(setup, nil); err != nil {
		return failure("Hiddify Core setup failed: "+err.Error(), false)
	}
	defer func() {
		if closeErr := hcore.Close(mode); closeErr != nil {
			fmt.Fprintln(os.Stderr, "Hiddify Core close:", closeErr)
		}
	}()

	address := hcore.GrpcListenAddress(mode)
	if address == "" {
		return failure("Hiddify Core did not publish its local gRPC address", false)
	}

	conn, err := grpc.NewClient(address, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		return failure("connect to local Hiddify Core RPC: "+err.Error(), false)
	}
	defer conn.Close()
	client := hcore.NewCoreClient(conn)

	settingsCtx, settingsCancel := context.WithTimeout(context.Background(), 10*time.Second)
	settingsJSON := fmt.Sprintf(`{"enable-clash-api":false,"block-ads":false,"region":"other","default-proxy":"first","log-file":"/dev/null","enable-tun":false,"enable-tun-service":false,"set-system-proxy":false,"mixed-port":%d,"tproxy-port":0,"direct-port":0,"redirect-port":0}`, mixedPort)
	settingsResponse, settingsErr := client.ChangeHiddifySettings(settingsCtx, &hcore.ChangeHiddifySettingsRequest{
		HiddifySettingsJson: settingsJSON,
	})
	settingsCancel()
	if settingsErr != nil || settingsResponse == nil {
		return failure("apply safe Backend Hiddify settings: "+fmt.Sprint(settingsErr), false)
	}

	parseCtx, parseCancel := context.WithTimeout(context.Background(), 30*time.Second)
	parsed, err := client.Parse(parseCtx, &hcore.ParseRequest{Content: req.Config})
	parseCancel()
	if err != nil {
		return failure("Hiddify Core parser RPC failed: "+err.Error(), false)
	}
	if parsed == nil || parsed.GetResponseCode() != hcommon.ResponseCode_OK || strings.TrimSpace(parsed.GetContent()) == "" {
		message := "Hiddify Core rejected the config"
		if parsed != nil && parsed.GetMessage() != "" {
			message += ": " + parsed.GetMessage()
		}
		capability := isCapabilityRejection(message)
		out := failure(message, capability)
		if parsed != nil {
			out.SkippedLinks = parsed.GetSkippedLinks()
		}
		return out
	}
	if parsed.GetSkippedLinks() > 0 {
		return failure(fmt.Sprintf("Hiddify Core skipped %d config link(s); refusing a partial profile", parsed.GetSkippedLinks()), true)
	}

	// The profile uses Hiddify's defaults with a per-process loopback mixed port;
	// TUN, system proxy and Clash API are explicitly disabled.
	startCtx, startCancel := context.WithTimeout(context.Background(), 100*time.Second)
	defer startCancel()
	listener, err := client.CoreInfoListener(startCtx, &hcommon.Empty{})
	if err != nil {
		return failure("open Core lifecycle stream: "+err.Error(), false)
	}
	startResponse, err := client.StartService(startCtx, &hcore.StartRequest{
		ConfigContent: parsed.GetContent(),
		EnableRawConfig: false,
		ConfigName: "gmvpn-backend-probe",
	})
	if err != nil {
		return failure("Hiddify Core start RPC failed: "+err.Error(), false)
	}
	if startResponse != nil && (startResponse.GetMessageType() == hcore.MessageType_INSTANCE_NOT_STOPPED ||
		startResponse.GetMessageType() == hcore.MessageType_ERROR_BUILDING_CONFIG ||
		startResponse.GetMessageType() == hcore.MessageType_ERROR_PARSING_CONFIG) {
		return failure("Hiddify Core refused to start: "+startResponse.GetMessage(), false)
	}
	ready := false
	for !ready {
		info, recvErr := listener.Recv()
		if recvErr != nil {
			return failure("Hiddify Core did not reach a running state: "+recvErr.Error(), false)
		}
		switch info.GetCoreState() {
		case hcore.CoreStates_STARTED, hcore.CoreStates_WAITING, hcore.CoreStates_NO_AVAILABLE_PROXIES:
			ready = true
		case hcore.CoreStates_STOPPED:
			if info.GetMessage() != "" {
				return failure("Hiddify Core start failed: "+info.GetMessage(), false)
			}
		}
	}

	proxyAddress := fmt.Sprintf("127.0.0.1:%d", mixedPort)
	if err := waitTCP(proxyAddress, 12*time.Second); err != nil {
		return failure("Hiddify Core mixed inbound did not become ready: "+err.Error(), false)
	}
	socksDetails := ""
	if req.Stage != "speed" {
		socksOK, details := verifySOCKS5(proxyAddress)
		if !socksOK {
			return result{
				Status: "inconclusive", LatencyMS: int64Ptr(time.Since(started).Milliseconds()),
				Details: "INCONCLUSIVE: Hiddify loopback mixed inbound failed SOCKS5 negotiation: " + details,
				TestCore: "hiddify-core", CoreRevision: coreRevision,
			}
		}
		socksDetails = details
	}

	stream, err := client.OutboundsInfo(startCtx, &hcommon.Empty{})
	if err != nil {
		return failure("open Hiddify outbound info stream: "+err.Error(), false)
	}
	var tag string
	for tag == "" {
		snapshot, recvErr := stream.Recv()
		if recvErr != nil {
			return failure("Hiddify Core returned no outbound snapshot: "+recvErr.Error(), false)
		}
		tag = selectProxyTag(snapshot)
	}
	httpClient := proxyHTTPClient(proxyAddress)

	var probeLatency *int64
	healthDetails := ""
	if req.Stage != "speed" {
		ok, latency, details := checkHTTPS204(httpClient)
		if !ok {
			return result{
				Status: "inconclusive", LatencyMS: int64Ptr(time.Since(started).Milliseconds()),
				Details: "INCONCLUSIVE: proxied HTTPS 204 was not confirmed. " + socksDetails + "; " + details,
				TestCore: "hiddify-core", CoreRevision: coreRevision,
			}
		}
		probeLatency = int64Ptr(latency)
		bodyOK, bodyDetails := checkSmallTransfer(httpClient)
		if !bodyOK {
			return result{
				Status: "inconclusive", LatencyMS: int64Ptr(time.Since(started).Milliseconds()),
				ProbeLatencyMS: probeLatency,
				Details: "INCONCLUSIVE: HTTPS 204 succeeded but 8 KiB transfer failed. " + socksDetails + "; " + bodyDetails,
				TestCore: "hiddify-core", CoreRevision: coreRevision,
			}
		}
		healthDetails = socksDetails + "; " + details + "; " + bodyDetails
		if req.Stage == "health" {
			return result{
				Status: "pass", LatencyMS: int64Ptr(time.Since(started).Milliseconds()),
				ProbeLatencyMS: probeLatency,
				Details: "HEALTH=PASS; " + healthDetails + "; SPEED=PENDING",
				TestCore: "hiddify-core", CoreRevision: coreRevision,
			}
		}
	}

	speedCtx, speedCancel := context.WithTimeout(startCtx, 75*time.Second)
	defer speedCancel()
	speedResponse, err := client.DownloadTest(speedCtx, &hcore.SpeedTestRequest{
		Tag: tag, Size: speedBytes, Parallel: 1,
	})
	if err != nil {
		return failure("Hiddify Core official DownloadTest RPC failed: "+err.Error(), false)
	}
	if speedResponse == nil || speedResponse.GetCode() != hcommon.ResponseCode_OK {
		message := "Hiddify Core official DownloadTest was rejected"
		if speedResponse != nil && speedResponse.GetMessage() != "" {
			message += ": " + speedResponse.GetMessage()
		}
		return result{
			Status: speedFailureStatus(req.Stage), LatencyMS: int64Ptr(time.Since(started).Milliseconds()),
			ProbeLatencyMS: probeLatency, Details: message,
			TestCore: "hiddify-core", CoreRevision: coreRevision,
		}
	}

	var speed *float64
	for {
		snapshot, recvErr := stream.Recv()
		if recvErr != nil {
			return result{
				Status: speedFailureStatus(req.Stage), LatencyMS: int64Ptr(time.Since(started).Milliseconds()),
				ProbeLatencyMS: probeLatency, Details: "Hiddify Core speed result stream ended: " + recvErr.Error(),
				TestCore: "hiddify-core", CoreRevision: coreRevision,
			}
		}
		if info := findOutbound(snapshot, tag); info != nil &&
			!info.GetDownloadTesting() && !info.GetDownloadQueued() && info.GetDownloadSpeed() != 0 {
			if info.GetDownloadSpeed() > 0 {
				speed = floatPtr(float64(info.GetDownloadSpeed()) / 1000.0)
			}
			break
		}
	}
	details := fmt.Sprintf("HIDDIFY_DOWNLOAD_TEST=%s; bytes=%d; outbound=%s", speedVerdict(speed), speedBytes, tag)
	if healthDetails != "" {
		details = "HEALTH=PASS; " + healthDetails + "; " + details
	}
	status := "pass"
	if speed == nil {
		details += "; speed test returned no positive throughput"
		status = speedFailureStatus(req.Stage)
	}
	return result{
		Status: status, LatencyMS: int64Ptr(time.Since(started).Milliseconds()),
		ProbeLatencyMS: probeLatency, DownloadSpeedKBPS: speed,
		Details: details, TestCore: "hiddify-core", CoreRevision: coreRevision,
	}
}

func isCapabilityRejection(message string) bool {
	value := strings.ToLower(message)
	if strings.Contains(value, "unsupported") ||
		strings.Contains(value, "unknown protocol") ||
		strings.Contains(value, "no outbounds found") ||
		strings.Contains(value, "no proxy server") {
		return true
	}
	return strings.Contains(value, "not supported") &&
		(strings.Contains(value, "protocol") || strings.Contains(value, "feature") ||
			strings.Contains(value, "transport") || strings.Contains(value, "security"))
}

func selectProxyTag(snapshot *hcore.OutboundGroupList) string {
	if snapshot == nil {
		return ""
	}
	for _, group := range snapshot.GetItems() {
		if group == nil {
			continue
		}
		for _, item := range group.GetItems() {
			if item == nil || item.GetIsGroup() || item.GetTag() == "" {
				continue
			}
			kind := strings.ToLower(item.GetType())
			if kind == "direct" || kind == "block" || kind == "dns" || kind == "selector" || kind == "urltest" {
				continue
			}
			return item.GetTag()
		}
	}
	return ""
}

func findOutbound(snapshot *hcore.OutboundGroupList, tag string) *hcore.OutboundInfo {
	if snapshot == nil {
		return nil
	}
	for _, group := range snapshot.GetItems() {
		if group == nil {
			continue
		}
		for _, item := range group.GetItems() {
			if item != nil && item.GetTag() == tag {
				return item
			}
		}
	}
	return nil
}

func proxyHTTPClient(address string) *http.Client {
	return &http.Client{
		Timeout: 12 * time.Second,
		Transport: &http.Transport{
			// Match the Backend's existing socks5h requests: domain names are
			// resolved by the proxy/Core, not by the runner's direct resolver.
			DialContext: func(ctx context.Context, network, target string) (net.Conn, error) {
				return dialSOCKS5(ctx, address, target)
			},
			ForceAttemptHTTP2: false,
		},
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func verifySOCKS5(proxyAddress string) (bool, string) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := dialSOCKS5(ctx, proxyAddress, "203.0.113.1:443")
	if err == nil {
		_ = conn.Close()
		return true, "SOCKS5_HANDSHAKE=PASS"
	}
	if strings.Contains(err.Error(), "SOCKS5 CONNECT failed") {
		// The SOCKS server accepted the greeting and returned a valid CONNECT
		// failure for the reserved TEST-NET address; the local SOCKS protocol works.
		return true, "SOCKS5_HANDSHAKE=PASS; remote CONNECT rejected as expected"
	}
	return false, err.Error()
}

func dialSOCKS5(ctx context.Context, proxyAddress, target string) (net.Conn, error) {
	conn, err := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "tcp", proxyAddress)
	if err != nil {
		return nil, err
	}
	fail := func(err error) (net.Conn, error) {
		_ = conn.Close()
		return nil, err
	}
	_ = conn.SetDeadline(time.Now().Add(8 * time.Second))
	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		return fail(err)
	}
	greeting := make([]byte, 2)
	if _, err := io.ReadFull(conn, greeting); err != nil {
		return fail(fmt.Errorf("SOCKS5 greeting read: %w", err))
	}
	if greeting[0] != 0x05 || greeting[1] != 0x00 {
		return fail(fmt.Errorf("SOCKS5 proxy rejected no-auth negotiation: %x", greeting))
	}

	host, portText, err := net.SplitHostPort(target)
	if err != nil {
		return fail(err)
	}
	portNumber, err := net.LookupPort("tcp", portText)
	if err != nil {
		return fail(err)
	}
	request := []byte{0x05, 0x01, 0x00}
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			request = append(request, 0x01)
			request = append(request, ip4...)
		} else {
			request = append(request, 0x04)
			request = append(request, ip.To16()...)
		}
	} else {
		if len(host) == 0 || len(host) > 255 {
			return fail(fmt.Errorf("invalid SOCKS5 domain length"))
		}
		request = append(request, 0x03, byte(len(host)))
		request = append(request, []byte(host)...)
	}
	var portBytes [2]byte
	binary.BigEndian.PutUint16(portBytes[:], uint16(portNumber))
	request = append(request, portBytes[:]...)
	if _, err := conn.Write(request); err != nil {
		return fail(err)
	}

	reply := make([]byte, 4)
	if _, err := io.ReadFull(conn, reply); err != nil {
		return fail(fmt.Errorf("SOCKS5 CONNECT reply read: %w", err))
	}
	if reply[0] != 0x05 || reply[1] != 0x00 {
		return fail(fmt.Errorf("SOCKS5 CONNECT failed: %x", reply))
	}
	var boundLength int
	switch reply[3] {
	case 0x01:
		boundLength = 4
	case 0x04:
		boundLength = 16
	case 0x03:
		domainLength := []byte{0}
		if _, err := io.ReadFull(conn, domainLength); err != nil {
			return fail(err)
		}
		boundLength = int(domainLength[0])
	default:
		return fail(fmt.Errorf("SOCKS5 proxy returned invalid address type %d", reply[3]))
	}
	if _, err := io.CopyN(io.Discard, conn, int64(boundLength+2)); err != nil {
		return fail(err)
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}

func checkHTTPS204(client *http.Client) (bool, int64, string) {
	targets := []string{
		"https://www.gstatic.com/generate_204",
		"https://cp.cloudflare.com/generate_204",
	}
	var failures []string
	for _, target := range targets {
		started := time.Now()
		req, _ := http.NewRequest(http.MethodGet, target, nil)
		req.Header.Set("Cache-Control", "no-cache")
		resp, err := client.Do(req)
		if err != nil {
			failures = append(failures, target+": "+err.Error())
			continue
		}
		_ = resp.Body.Close()
		elapsed := time.Since(started).Milliseconds()
		if resp.StatusCode == http.StatusNoContent {
			return true, elapsed, fmt.Sprintf("HTTP_204=%s; latency_ms=%d", target, elapsed)
		}
		failures = append(failures, fmt.Sprintf("%s: HTTP %d", target, resp.StatusCode))
	}
	return false, 0, strings.Join(failures, " | ")
}

func checkSmallTransfer(client *http.Client) (bool, string) {
	type target struct {
		name  string
		url   string
		rangeHeader string
	}
	targets := []target{
		{name: "Cloudflare", url: "https://speed.cloudflare.com/__down?bytes=8192"},
		{name: "CacheFly", url: "https://cachefly.cachefly.net/1mb.test", rangeHeader: "bytes=0-8191"},
	}
	var failures []string
	for _, item := range targets {
		req, _ := http.NewRequest(http.MethodGet, item.url, nil)
		req.Header.Set("Accept-Encoding", "identity")
		req.Header.Set("Cache-Control", "no-cache")
		if item.rangeHeader != "" {
			req.Header.Set("Range", item.rangeHeader)
		}
		resp, err := client.Do(req)
		if err != nil {
			failures = append(failures, item.name+": "+err.Error())
			continue
		}
		n, readErr := io.CopyN(io.Discard, resp.Body, 8192)
		_ = resp.Body.Close()
		if readErr == nil && n == 8192 && (resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusPartialContent) {
			return true, fmt.Sprintf("HEALTH_BODY_8K=%s", item.name)
		}
		failures = append(failures, fmt.Sprintf("%s: status=%d bytes=%d error=%v", item.name, resp.StatusCode, n, readErr))
	}
	return false, strings.Join(failures, " | ")
}

func speedVerdict(speed *float64) string {
	if speed == nil {
		return "FAIL"
	}
	return "PASS"
}

func speedFailureStatus(stage string) string {
	if stage == "all" {
		return "pass" // Backend's Health verdict remains independent from Speed.
	}
	return "fail"
}

func waitTCP(address string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	var last error
	for time.Now().Before(deadline) {
		conn, err := net.DialTimeout("tcp", address, 250*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			return nil
		}
		last = err
		time.Sleep(100 * time.Millisecond)
	}
	return fmt.Errorf("timed out waiting for %s: %w", address, last)
}

func availableLoopbackPort() (int, error) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	port := listener.Addr().(*net.TCPAddr).Port
	if err := listener.Close(); err != nil {
		return 0, err
	}
	return port, nil
}

func int64Ptr(value int64) *int64 { return &value }
func floatPtr(value float64) *float64 { return &value }

