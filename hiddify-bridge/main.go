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
	Status              string                 `json:"status"`
	LatencyMS           *int64                 `json:"latency_ms"`
	ProbeLatencyMS      *int64                 `json:"probe_latency_ms"`
	DownloadSpeedKBPS   *float64               `json:"download_speed_kbps"`
	Details             string                 `json:"details"`
	TestCore            string                 `json:"test_core"`
	CoreRevision        string                 `json:"core_revision"`
	CapabilityRejection bool                   `json:"capability_rejection"`
	SkippedLinks        int32                  `json:"skipped_links,omitempty"`
	Diagnostics         map[string]interface{} `json:"diagnostics,omitempty"`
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
	diagnostics := map[string]interface{}{
		"engine": "hiddify-core",
		"core_revision": coreRevision,
		"stage": req.Stage,
		"api_path": "Hiddify Core gRPC",
	}
	recordPhase := func(name, status string, phaseStarted time.Time, fields map[string]interface{}) {
		phase := map[string]interface{}{
			"name": name,
			"status": status,
			"duration_ms": time.Since(phaseStarted).Milliseconds(),
		}
		for key, value := range fields {
			phase[key] = value
		}
		phases, _ := diagnostics["phases"].([]map[string]interface{})
		diagnostics["phases"] = append(phases, phase)
	}
	defer func() {
		diagnostics["total_duration_ms"] = time.Since(started).Milliseconds()
		out.Diagnostics = diagnostics
		if out.TestCore == "" {
			out.TestCore = "hiddify-core"
		}
		if out.CoreRevision == "" {
			out.CoreRevision = coreRevision
		}
		if out.LatencyMS == nil {
			out.LatencyMS = int64Ptr(time.Since(started).Milliseconds())
		}
	}()

	phaseStarted := time.Now()
	root, err := os.MkdirTemp("", "gmvpn-hiddify-core-")
	if err != nil {
		recordPhase("workspace", "error", phaseStarted, map[string]interface{}{"error": err.Error()})
		return failure("create isolated Core workspace: "+err.Error(), false)
	}
	defer os.RemoveAll(root)
	tempDir := filepath.Join(root, "tmp")
	if err := os.MkdirAll(tempDir, 0o700); err != nil {
		recordPhase("workspace", "error", phaseStarted, map[string]interface{}{"error": err.Error()})
		return failure("create Core temp directory: "+err.Error(), false)
	}
	recordPhase("workspace", "pass", phaseStarted, map[string]interface{}{"temp_directory_created": true})

	phaseStarted = time.Now()
	mixedPort, err := availableLoopbackPort()
	if err != nil {
		recordPhase("allocate_inbound", "error", phaseStarted, map[string]interface{}{"error": err.Error()})
		return failure("allocate Hiddify loopback mixed port: "+err.Error(), false)
	}
	diagnostics["local_mixed_inbound"] = map[string]interface{}{"listen_host": "127.0.0.1", "listen_port": mixedPort}

	mode := hcore.SetupMode_GRPC_BACKGROUND_INSECURE
	setup := &hcore.SetupRequest{
		BasePath: root, WorkingDir: root, TempDir: tempDir,
		Listen: "127.0.0.1:0", Mode: mode, Debug: true,
	}
	if err := hcore.Setup(setup, nil); err != nil {
		recordPhase("core_setup", "error", phaseStarted, map[string]interface{}{"error": err.Error()})
		return failure("Hiddify Core setup failed: "+err.Error(), false)
	}
	recordPhase("core_setup", "pass", phaseStarted, map[string]interface{}{"mode": fmt.Sprint(mode), "debug_logs_enabled": true})
	defer func() {
		if closeErr := hcore.Close(mode); closeErr != nil {
			fmt.Fprintln(os.Stderr, "Hiddify Core close:", closeErr)
		}
	}()

	phaseStarted = time.Now()
	address := hcore.GrpcListenAddress(mode)
	if address == "" {
		recordPhase("grpc_connect", "error", phaseStarted, map[string]interface{}{"error": "empty gRPC listen address"})
		return failure("Hiddify Core did not publish its local gRPC address", false)
	}
	conn, err := grpc.NewClient(address, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		recordPhase("grpc_connect", "error", phaseStarted, map[string]interface{}{"address": address, "error": err.Error()})
		return failure("connect to local Hiddify Core RPC: "+err.Error(), false)
	}
	defer conn.Close()
	client := hcore.NewCoreClient(conn)
	recordPhase("grpc_connect", "pass", phaseStarted, map[string]interface{}{"address": address})

	phaseStarted = time.Now()
	settingsJSON := fmt.Sprintf(`{"enable-clash-api":false,"block-ads":false,"region":"other","default-proxy":"first","log-file":"/dev/null","enable-tun":false,"enable-tun-service":false,"set-system-proxy":false,"mixed-port":%d,"tproxy-port":0,"direct-port":0,"redirect-port":0}`, mixedPort)
	settingsCtx, settingsCancel := context.WithTimeout(context.Background(), 10*time.Second)
	settingsResponse, settingsErr := client.ChangeHiddifySettings(settingsCtx, &hcore.ChangeHiddifySettingsRequest{
		HiddifySettingsJson: settingsJSON,
	})
	settingsCancel()
	if settingsErr != nil || settingsResponse == nil || settingsResponse.GetCode() != hcommon.ResponseCode_OK {
		message := fmt.Sprint(settingsErr)
		fields := map[string]interface{}{"rpc": "ChangeHiddifySettings"}
		if settingsResponse != nil {
			fields["response_code"] = fmt.Sprint(settingsResponse.GetCode())
			fields["response_message"] = settingsResponse.GetMessage()
			if settingsResponse.GetMessage() != "" {
				message = settingsResponse.GetMessage()
			}
		}
		if settingsErr != nil {
			fields["error"] = settingsErr.Error()
		}
		recordPhase("change_hiddify_settings_rpc", "error", phaseStarted, fields)
		return failure("apply safe Backend Hiddify settings: "+message, false)
	}
	recordPhase("change_hiddify_settings_rpc", "pass", phaseStarted, map[string]interface{}{
		"rpc": "ChangeHiddifySettings", "response_code": fmt.Sprint(settingsResponse.GetCode()),
		"response_message": settingsResponse.GetMessage(),
		"tun_enabled": false, "system_proxy_enabled": false, "clash_api_enabled": false,
	})

	phaseStarted = time.Now()
	parseCtx, parseCancel := context.WithTimeout(context.Background(), 30*time.Second)
	parsed, err := client.Parse(parseCtx, &hcore.ParseRequest{Content: req.Config, Debug: true})
	parseCancel()
	if err != nil {
		recordPhase("parse_rpc", "error", phaseStarted, map[string]interface{}{"rpc": "Parse", "error": err.Error()})
		return failure("Hiddify Core parser RPC failed: "+err.Error(), false)
	}
	parseFields := map[string]interface{}{"rpc": "Parse"}
	if parsed != nil {
		parseFields["response_code"] = fmt.Sprint(parsed.GetResponseCode())
		parseFields["response_message"] = parsed.GetMessage()
		parseFields["protection"] = fmt.Sprint(parsed.GetProtection())
		parseFields["has_password"] = parsed.GetHasPassword()
		parseFields["need_password"] = parsed.GetNeedPassword()
		parseFields["skipped_links"] = parsed.GetSkippedLinks()
		parseFields["skipped_reason"] = parsed.GetSkippedReason()
	}
	if parsed == nil || parsed.GetResponseCode() != hcommon.ResponseCode_OK || strings.TrimSpace(parsed.GetContent()) == "" {
		message := "Hiddify Core rejected the config"
		if parsed != nil && parsed.GetMessage() != "" {
			message += ": " + parsed.GetMessage()
		}
		capability := isCapabilityRejection(message)
		recordPhase("parse_rpc", "rejected", phaseStarted, parseFields)
		out := failure(message, capability)
		if parsed != nil {
			out.SkippedLinks = parsed.GetSkippedLinks()
		}
		return out
	}
	if parsed.GetSkippedLinks() > 0 {
		recordPhase("parse_rpc", "partial_rejection", phaseStarted, parseFields)
		out := failure(fmt.Sprintf("Hiddify Core skipped %d config link(s): %s", parsed.GetSkippedLinks(), parsed.GetSkippedReason()), true)
		out.SkippedLinks = parsed.GetSkippedLinks()
		return out
	}
	recordPhase("parse_rpc", "pass", phaseStarted, parseFields)

	phaseStarted = time.Now()
	startCtx, startCancel := context.WithTimeout(context.Background(), 100*time.Second)
	defer startCancel()
	listener, err := client.CoreInfoListener(startCtx, &hcommon.Empty{})
	if err != nil {
		recordPhase("core_lifecycle_listener", "error", phaseStarted, map[string]interface{}{"rpc": "CoreInfoListener", "error": err.Error()})
		return failure("open Core lifecycle stream: "+err.Error(), false)
	}
	startResponse, err := client.StartService(startCtx, &hcore.StartRequest{
		ConfigContent: parsed.GetContent(), EnableRawConfig: false, ConfigName: "gmvpn-backend-probe",
	})
	if err != nil {
		recordPhase("start_service_rpc", "error", phaseStarted, map[string]interface{}{"rpc": "StartService", "error": err.Error()})
		return failure("Hiddify Core start RPC failed: "+err.Error(), false)
	}
	startFields := map[string]interface{}{"rpc": "StartService"}
	if startResponse != nil {
		startFields["message_type"] = fmt.Sprint(startResponse.GetMessageType())
		startFields["response_message"] = startResponse.GetMessage()
	}
	if startResponse != nil && (startResponse.GetMessageType() == hcore.MessageType_INSTANCE_NOT_STOPPED ||
		startResponse.GetMessageType() == hcore.MessageType_ERROR_BUILDING_CONFIG ||
		startResponse.GetMessageType() == hcore.MessageType_ERROR_PARSING_CONFIG) {
		recordPhase("start_service_rpc", "rejected", phaseStarted, startFields)
		return failure("Hiddify Core refused to start: "+startResponse.GetMessage(), false)
	}
	recordPhase("start_service_rpc", "accepted", phaseStarted, startFields)

	phaseStarted = time.Now()
	var coreState string
	var coreMessage string
	ready := false
	for !ready {
		info, recvErr := listener.Recv()
		if recvErr != nil {
			recordPhase("core_ready", "error", phaseStarted, map[string]interface{}{"error": recvErr.Error(), "last_state": coreState, "last_message": coreMessage})
			return failure("Hiddify Core did not reach a running state: "+recvErr.Error(), false)
		}
		coreState = fmt.Sprint(info.GetCoreState())
		coreMessage = info.GetMessage()
		diagnostics["last_core_state"] = map[string]interface{}{"state": coreState, "message": coreMessage}
		switch info.GetCoreState() {
		case hcore.CoreStates_STARTED, hcore.CoreStates_WAITING, hcore.CoreStates_NO_AVAILABLE_PROXIES:
			ready = true
		case hcore.CoreStates_STOPPED:
			if coreMessage != "" {
				recordPhase("core_ready", "error", phaseStarted, map[string]interface{}{"state": coreState, "message": coreMessage})
				return failure("Hiddify Core start failed: "+coreMessage, false)
			}
		}
	}
	recordPhase("core_ready", "pass", phaseStarted, map[string]interface{}{"state": coreState, "message": coreMessage})

	phaseStarted = time.Now()
	proxyAddress := fmt.Sprintf("127.0.0.1:%d", mixedPort)
	if err := waitTCP(proxyAddress, 12*time.Second); err != nil {
		recordPhase("mixed_inbound_ready", "error", phaseStarted, map[string]interface{}{"address": proxyAddress, "error": err.Error()})
		return failure("Hiddify Core mixed inbound did not become ready: "+err.Error(), false)
	}
	recordPhase("mixed_inbound_ready", "pass", phaseStarted, map[string]interface{}{"address": proxyAddress})

	phaseStarted = time.Now()
	snapshotCtx, snapshotCancel := context.WithTimeout(startCtx, 12*time.Second)
	snapshotStream, err := client.OutboundsInfo(snapshotCtx, &hcommon.Empty{})
	if err != nil {
		snapshotCancel()
		recordPhase("outbounds_info_initial", "error", phaseStarted, map[string]interface{}{"rpc": "OutboundsInfo", "error": err.Error()})
		return failure("open Hiddify outbound info stream: "+err.Error(), false)
	}
	initialSnapshot, err := snapshotStream.Recv()
	snapshotCancel()
	if err != nil {
		recordPhase("outbounds_info_initial", "error", phaseStarted, map[string]interface{}{"rpc": "OutboundsInfo", "error": err.Error()})
		return failure("Hiddify Core returned no outbound snapshot: "+err.Error(), false)
	}
	groupCount := 0
	if initialSnapshot != nil {
		groupCount = len(initialSnapshot.GetItems())
	}
	tag := selectProxyTag(initialSnapshot)
	if tag == "" {
		recordPhase("outbounds_info_initial", "error", phaseStarted, map[string]interface{}{"rpc": "OutboundsInfo", "outbound_groups": groupCount, "error": "no selectable proxy outbound found"})
		return failure("Hiddify Core returned no selectable proxy outbound", false)
	}
	initialInfo := findOutbound(initialSnapshot, tag)
	diagnostics["selected_outbound"] = outboundDiagnostics(initialInfo)
	recordPhase("outbounds_info_initial", "pass", phaseStarted, map[string]interface{}{
		"rpc": "OutboundsInfo", "outbound_groups": groupCount, "selected_tag": tag,
		"selected_outbound": outboundDiagnostics(initialInfo),
	})

	var probeLatency *int64
	healthStatus := "not_run"
	healthDetails := ""
	if req.Stage != "speed" {
		phaseStarted = time.Now()
		var previousURLTestTime time.Time
		if initialInfo != nil && initialInfo.GetUrlTestTime() != nil {
			previousURLTestTime = initialInfo.GetUrlTestTime().AsTime()
		}
		urlTestCtx, urlTestCancel := context.WithTimeout(startCtx, 45*time.Second)
		urlResponse, urlErr := client.UrlTest(urlTestCtx, &hcore.UrlTestRequest{Tag: tag})
		urlTestCancel()
		if urlErr != nil {
			healthStatus = "inconclusive"
			healthDetails = "Hiddify Core UrlTest RPC failed: " + urlErr.Error()
			recordPhase("url_test_rpc", "error", phaseStarted, map[string]interface{}{"rpc": "UrlTest", "tag": tag, "error": urlErr.Error()})
			out = result{Status: "inconclusive", Details: healthDetails, TestCore: "hiddify-core", CoreRevision: coreRevision}
			out.Diagnostics = diagnostics
			diagnostics["health_status"] = healthStatus
			return out
		}
		if urlResponse == nil || urlResponse.GetCode() != hcommon.ResponseCode_OK {
			message := "Hiddify Core UrlTest request was rejected"
			if urlResponse != nil && urlResponse.GetMessage() != "" {
				message += ": " + urlResponse.GetMessage()
			}
			healthStatus = "inconclusive"
			healthDetails = message
			fields := map[string]interface{}{"rpc": "UrlTest", "tag": tag}
			if urlResponse != nil {
				fields["response_code"] = fmt.Sprint(urlResponse.GetCode())
				fields["response_message"] = urlResponse.GetMessage()
			}
			recordPhase("url_test_rpc", "rejected", phaseStarted, fields)
			out = result{Status: "inconclusive", Details: healthDetails, TestCore: "hiddify-core", CoreRevision: coreRevision}
			out.Diagnostics = diagnostics
			diagnostics["health_status"] = healthStatus
			return out
		}
		recordPhase("url_test_rpc", "accepted", phaseStarted, map[string]interface{}{
			"rpc": "UrlTest", "tag": tag, "response_code": fmt.Sprint(urlResponse.GetCode()), "response_message": urlResponse.GetMessage(),
		})

		phaseStarted = time.Now()
		urlStreamCtx, urlStreamCancel := context.WithTimeout(startCtx, 45*time.Second)
		urlStream, streamErr := client.OutboundsInfo(urlStreamCtx, &hcommon.Empty{})
		if streamErr != nil {
			urlStreamCancel()
			healthStatus = "inconclusive"
			healthDetails = "open OutboundsInfo after UrlTest: " + streamErr.Error()
			recordPhase("url_test_result", "error", phaseStarted, map[string]interface{}{"rpc": "OutboundsInfo", "error": streamErr.Error()})
			out = result{Status: "inconclusive", Details: healthDetails, TestCore: "hiddify-core", CoreRevision: coreRevision}
			out.Diagnostics = diagnostics
			diagnostics["health_status"] = healthStatus
			return out
		}
		var testedInfo *hcore.OutboundInfo
		for testedInfo == nil {
			snapshot, recvErr := urlStream.Recv()
			if recvErr != nil {
				break
			}
			candidate := findOutbound(snapshot, tag)
			if candidate != nil && candidate.GetUrlTestTime() != nil {
				currentTime := candidate.GetUrlTestTime().AsTime()
				if currentTime.After(previousURLTestTime) {
					testedInfo = candidate
					break
				}
			}
		}
		urlStreamCancel()
		if testedInfo == nil {
			healthStatus = "inconclusive"
			healthDetails = "Hiddify Core UrlTest did not publish a fresh OutboundInfo result before timeout"
			recordPhase("url_test_result", "timeout", phaseStarted, map[string]interface{}{
				"rpc": "OutboundsInfo", "tag": tag, "previous_url_test_time": previousURLTestTime.UTC().Format(time.RFC3339Nano),
				"error": healthDetails,
			})
			out = result{Status: "inconclusive", Details: healthDetails, TestCore: "hiddify-core", CoreRevision: coreRevision}
			out.Diagnostics = diagnostics
			diagnostics["health_status"] = healthStatus
			return out
		}
		urlInfo := outboundDiagnostics(testedInfo)
		diagnostics["url_test"] = map[string]interface{}{
			"rpc": "UrlTest", "tag": tag, "result": urlInfo,
			"previous_url_test_time": previousURLTestTime.UTC().Format(time.RFC3339Nano),
		}
		if testedInfo.GetError() != "" {
			healthStatus = "fail"
			healthDetails = "Hiddify Core UrlTest failed: " + testedInfo.GetError()
		} else {
			healthStatus = "pass"
			probeLatency = int64Ptr(int64(testedInfo.GetUrlTestDelay()))
			healthDetails = fmt.Sprintf("HIDDIFY_URL_TEST=PASS; delay_ms=%d; outbound=%s", testedInfo.GetUrlTestDelay(), tag)
		}
		recordPhase("url_test_result", healthStatus, phaseStarted, map[string]interface{}{"rpc": "OutboundsInfo", "tag": tag, "outbound": urlInfo})
		diagnostics["health_status"] = healthStatus
		if req.Stage == "health" || healthStatus != "pass" {
			status := healthStatus
			if status == "not_run" {
				status = "inconclusive"
			}
			out = result{
				Status: status, LatencyMS: int64Ptr(time.Since(started).Milliseconds()),
				ProbeLatencyMS: probeLatency, Details: healthDetails,
				TestCore: "hiddify-core", CoreRevision: coreRevision,
			}
			return out
		}
	}

	phaseStarted = time.Now()
	speedCtx, speedCancel := context.WithTimeout(startCtx, 75*time.Second)
	speedResponse, speedErr := client.DownloadTest(speedCtx, &hcore.SpeedTestRequest{
		Tag: tag, Size: speedBytes, Parallel: 1,
	})
	speedCancel()
	if speedErr != nil {
		recordPhase("download_test_rpc", "error", phaseStarted, map[string]interface{}{"rpc": "DownloadTest", "tag": tag, "size_bytes": speedBytes, "parallel": 1, "error": speedErr.Error()})
		out = result{Status: "inconclusive", ProbeLatencyMS: probeLatency, Details: "Hiddify Core official DownloadTest RPC failed: "+speedErr.Error(), TestCore: "hiddify-core", CoreRevision: coreRevision}
		return out
	}
	if speedResponse == nil || speedResponse.GetCode() != hcommon.ResponseCode_OK {
		message := "Hiddify Core official DownloadTest was rejected"
		fields := map[string]interface{}{"rpc": "DownloadTest", "tag": tag, "size_bytes": speedBytes, "parallel": 1}
		if speedResponse != nil {
			fields["response_code"] = fmt.Sprint(speedResponse.GetCode())
			fields["response_message"] = speedResponse.GetMessage()
			if speedResponse.GetMessage() != "" {
				message += ": " + speedResponse.GetMessage()
			}
		}
		recordPhase("download_test_rpc", "rejected", phaseStarted, fields)
		out = result{Status: "inconclusive", ProbeLatencyMS: probeLatency, Details: message, TestCore: "hiddify-core", CoreRevision: coreRevision}
		return out
	}
	recordPhase("download_test_rpc", "accepted", phaseStarted, map[string]interface{}{
		"rpc": "DownloadTest", "tag": tag, "size_bytes": speedBytes, "parallel": 1,
		"response_code": fmt.Sprint(speedResponse.GetCode()), "response_message": speedResponse.GetMessage(),
	})

	phaseStarted = time.Now()
	speedStreamCtx, speedStreamCancel := context.WithTimeout(startCtx, 80*time.Second)
	speedStream, streamErr := client.OutboundsInfo(speedStreamCtx, &hcommon.Empty{})
	if streamErr != nil {
		speedStreamCancel()
		recordPhase("download_test_result", "error", phaseStarted, map[string]interface{}{"rpc": "OutboundsInfo", "error": streamErr.Error()})
		out = result{Status: "inconclusive", ProbeLatencyMS: probeLatency, Details: "open OutboundsInfo after DownloadTest: "+streamErr.Error(), TestCore: "hiddify-core", CoreRevision: coreRevision}
		return out
	}
	var speedInfo *hcore.OutboundInfo
	for speedInfo == nil {
		snapshot, recvErr := speedStream.Recv()
		if recvErr != nil {
			break
		}
		candidate := findOutbound(snapshot, tag)
		if candidate != nil && !candidate.GetDownloadTesting() && !candidate.GetDownloadQueued() && candidate.GetDownloadSpeed() != 0 {
			speedInfo = candidate
			break
		}
	}
	speedStreamCancel()
	if speedInfo == nil {
		recordPhase("download_test_result", "timeout", phaseStarted, map[string]interface{}{"rpc": "OutboundsInfo", "tag": tag, "error": "no completed DownloadTest result before timeout"})
		out = result{Status: "inconclusive", ProbeLatencyMS: probeLatency, Details: "Hiddify Core DownloadTest did not publish a completed OutboundInfo result before timeout", TestCore: "hiddify-core", CoreRevision: coreRevision}
		return out
	}
	speedOutbound := outboundDiagnostics(speedInfo)
	downloadBytesPerSecond := speedInfo.GetDownloadSpeed()
	diagnostics["download_test"] = map[string]interface{}{
		"rpc": "DownloadTest", "tag": tag, "requested_size_bytes": speedBytes, "parallel": 1,
		"outbound_result": speedOutbound,
		"download_bytes_per_second": downloadBytesPerSecond,
		"download_speed_kbps": float64(downloadBytesPerSecond) / 1000.0,
		"cached": speedInfo.GetDownloadSpeedCached(),
		"testing": speedInfo.GetDownloadTesting(),
		"queued": speedInfo.GetDownloadQueued(),
	}
	speedStatus := "pass"
	var speed *float64
	if downloadBytesPerSecond > 0 {
		speed = floatPtr(float64(downloadBytesPerSecond) / 1000.0)
	} else {
		speedStatus = "fail"
	}
	recordPhase("download_test_result", speedStatus, phaseStarted, map[string]interface{}{
		"rpc": "OutboundsInfo", "tag": tag, "outbound": speedOutbound,
		"download_bytes_per_second": downloadBytesPerSecond,
	})
	diagnostics["speed_status"] = speedStatus
	details := fmt.Sprintf("SPEED=%s; HIDDIFY_DOWNLOAD_TEST=%s; bytes=%d; outbound=%s; bytes_per_second=%d", strings.ToUpper(speedStatus), strings.ToUpper(speedStatus), speedBytes, tag, downloadBytesPerSecond)
	if healthDetails != "" {
		details = healthDetails + "; " + details
	}
	status := speedStatus
	if req.Stage == "speed" && speedStatus == "pass" {
		status = "pass"
	}
	out = result{
		Status: status, LatencyMS: int64Ptr(time.Since(started).Milliseconds()),
		ProbeLatencyMS: probeLatency, DownloadSpeedKBPS: speed,
		Details: details, TestCore: "hiddify-core", CoreRevision: coreRevision,
	}
	return out
}

func outboundDiagnostics(info *hcore.OutboundInfo) map[string]interface{} {
	if info == nil {
		return map[string]interface{}{"available": false}
	}
	value := map[string]interface{}{
		"available": true,
		"tag": info.GetTag(),
		"type": info.GetType(),
		"status": fmt.Sprint(info.GetStatus()),
		"is_selected": info.GetIsSelected(),
		"is_group": info.GetIsGroup(),
		"is_secure": info.GetIsSecure(),
		"insecure_reason": info.GetInsecureReason(),
		"url_test_delay_ms": info.GetUrlTestDelay(),
		"error": info.GetError(),
		"download_bytes_per_second": info.GetDownloadSpeed(),
		"download_testing": info.GetDownloadTesting(),
		"download_queued": info.GetDownloadQueued(),
		"download_speed_cached": info.GetDownloadSpeedCached(),
		"upload_bytes_per_second": info.GetUploadSpeed(),
		"upload_testing": info.GetUploadTesting(),
		"upload_queued": info.GetUploadQueued(),
	}
	if info.GetUrlTestTime() != nil {
		value["url_test_time"] = info.GetUrlTestTime().AsTime().UTC().Format(time.RFC3339Nano)
	}
	return value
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

