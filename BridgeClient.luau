-- === BridgeClient.luau (All 1974 lines, 71967 bytes) ===
--!optimize 2
--!native
-- Module 2: BridgeClient.luau (Delta ARM64 Full-Core Takeover, Pre-HTTP Big-Core Benchmark + JSON Cache, HMAC Bridge Loop)

local HttpService = game:GetService("HttpService")
local RunService = game:GetService("RunService")
local Players = game:GetService("Players")
local UserInputService = game:GetService("UserInputService")
local Lighting = game:GetService("Lighting")

local CONFIG = {
	-- GitHub Raw JSON Config & Kernel Module
	ConfigRawUrl = "https://raw.githubusercontent.com/deep9-ship-it/Ds99coonnect/refs/heads/main/Config",
	KernelModuleUrl = "https://raw.githubusercontent.com/deep9-ship-it/Ds99coonnect/refs/heads/main/YespowerTide.luau",
	KernelCacheFile = "ds_yespowertide_kernel.luau",
	ConfigCacheBust = true,
	ConfigMinRefreshIntervalSec = 4,

	-- Local Preset / Fallback (used only if GitHub Raw is unreachable or invalid)
	BridgeUrl = "https://quick-fox-b050c155.tunnl.gg",
	BridgeKey = "DSproject-74928163",

	-- Network Loop
	RetryDelaySec = 5,
	HeartbeatSec = 4,
	ClockResyncSec = 600,

	-- Pre-HTTP Calibration & Persistence (Tested STRICTLY BEFORE HTTP GET /job; zero disk/JSON inside hash loop)
	PerfProfileFile = "ds_bridge_perf_profile.json",
	ForceRebenchmark = false,
	BenchPerFrameBudgetSec = 0.012,
	BenchKatBudgetSec = 0.045,
	BenchCoreSweepSec = 1.80,
	BenchCoreSliceSec = 0.035,

	-- Big/Prime Core Bounds (1 core min guaranteed full takeover, up to 4-6 max)
	MinCores = 1,
	MaxCores = 6,

	-- Full-Core Takeover Settings (Take over 1 full core minimum at ~97-99% duty cycle)
	TakeoverMode = "full_core", -- "full_core" | "fps_governed"
	FullCoreMinSliceSec = 0.18,
	FullCoreTargetSliceSec = 0.28,
	FullCoreMaxSliceSec = 0.42,

	-- Delta Executor Engine/Thermal Optimization (keeps Big ARM64 cores at max boost)
	Disable3DRendering = true,
	StripEffectsForThermals = true,
	ExecutorFpsCap = 240,

	-- Optional FPS-Governed Fallback Parameters (only used if remote Config switches TakeoverMode = "fps_governed")
	TargetFps = 45,
	TargetDeadbandLowFps = 44.2,
	BoostAboveFps = 45.0,
	PauseBelowFps = 7,
	ResumeAtFps = 13,
	MinSliceSec = 0.0010,
	LowFpsSliceSec = 0.0008,
	MaxSliceSec = 0.0220,
	RampIntervalSec = 0.45,
	SoftCeilingDecaySec = 22.0,
	LagSpikeDtSec = 0.065,
	LagSpikeCooldownSec = 0.35,

	ForceSubmitAllAlgos = false,
	Debug = false,
}

local function trimStr(s: any): string
	if type(s) ~= "string" then
		return ""
	end
	return (s:match("^%s*(.-)%s*$") or "")
end

local function normalizeHttpUrl(raw: any): string?
	local s = trimStr(raw):gsub("/+$", "")
	if s:match("^https?://[%w%.%-_:]+") then
		return s
	end
	return nil
end

local function debugLog(msg: any)
	if CONFIG.Debug then
		print("[DSBridge-TIDE] " .. tostring(msg))
	end
end

CONFIG.BridgeUrl = normalizeHttpUrl(CONFIG.BridgeUrl) or CONFIG.BridgeUrl
CONFIG.BridgeKey = trimStr(CONFIG.BridgeKey)

-- Prevent duplicate instances on re-execute & clean up previous listeners
local myRunId = 1
if getgenv then
	if getgenv().SILENT_BRIDGE_FPS_CONN then
		pcall(function() getgenv().SILENT_BRIDGE_FPS_CONN:Disconnect() end)
		getgenv().SILENT_BRIDGE_FPS_CONN = nil
	end
	if type(getgenv().SILENT_BRIDGE_STOP_ACTORS) == "function" then
		pcall(getgenv().SILENT_BRIDGE_STOP_ACTORS)
		getgenv().SILENT_BRIDGE_STOP_ACTORS = nil
	end
	if type(getgenv().SILENT_BRIDGE_CLEANUP) == "function" then
		pcall(getgenv().SILENT_BRIDGE_CLEANUP)
		getgenv().SILENT_BRIDGE_CLEANUP = nil
	end
	myRunId = (getgenv().SILENT_BRIDGE_RUN_ID or 0) + 1
	getgenv().SILENT_BRIDGE_RUN_ID = myRunId
end

local function isActive(): boolean
	if getgenv and getgenv().SILENT_BRIDGE_RUN_ID ~= myRunId then
		return false
	end
	return true
end

local REQ_FUNC = (request or http_request or (http and http.request) or (syn and syn.request) or (fluxus and fluxus.request))

-- ============================================================================
-- Compact Typed SHA-256 + HMAC-SHA256 for Bridge Auth
-- ============================================================================
local TWO_32 = 4294967296.0

local K_SHA: { number } = {
	0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
	0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
	0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
	0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
	0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
	0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
	0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
	0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
}

local function u32ToBytes(n: number): string
	return string.char(
		bit32.band(bit32.rshift(n, 24), 0xFF),
		bit32.band(bit32.rshift(n, 16), 0xFF),
		bit32.band(bit32.rshift(n, 8), 0xFF),
		bit32.band(n, 0xFF)
	)
end

local SHA_H = table.create(8, 0)
local SHA_W = table.create(64, 0)
local HMAC_IPAD = table.create(64, "")
local HMAC_OPAD = table.create(64, "")

local function sha256CompressWords(H: { number }, W: { number })
	for t = 17, 64 do
		local w15 = W[t - 15]
		local w2 = W[t - 2]
		local s0 = bit32.bxor(bit32.rrotate(w15, 7), bit32.rrotate(w15, 18), bit32.rshift(w15, 3))
		local s1 = bit32.bxor(bit32.rrotate(w2, 17), bit32.rrotate(w2, 19), bit32.rshift(w2, 10))
		W[t] = bit32.band(W[t - 16] + s0 + W[t - 7] + s1, 0xFFFFFFFF)
	end
	local a, b, c, d = H[1], H[2], H[3], H[4]
	local e, f, g, h = H[5], H[6], H[7], H[8]
	for t = 1, 64 do
		local S1 = bit32.bxor(bit32.rrotate(e, 6), bit32.rrotate(e, 11), bit32.rrotate(e, 25))
		local ch = bit32.bxor(g, bit32.band(e, bit32.bxor(f, g)))
		local temp1 = h + S1 + ch + K_SHA[t] + W[t]
		local S0 = bit32.bxor(bit32.rrotate(a, 2), bit32.rrotate(a, 13), bit32.rrotate(a, 22))
		local maj = bit32.bor(bit32.band(a, b), bit32.band(c, bit32.bor(a, b)))
		local temp2 = S0 + maj
		h, g, f = g, f, e
		e = d + temp1
		d, c, b = c, b, a
		a = temp1 + temp2
	end
	H[1] = bit32.band(H[1] + a, 0xFFFFFFFF); H[2] = bit32.band(H[2] + b, 0xFFFFFFFF)
	H[3] = bit32.band(H[3] + c, 0xFFFFFFFF); H[4] = bit32.band(H[4] + d, 0xFFFFFFFF)
	H[5] = bit32.band(H[5] + e, 0xFFFFFFFF); H[6] = bit32.band(H[6] + f, 0xFFFFFFFF)
	H[7] = bit32.band(H[7] + g, 0xFFFFFFFF); H[8] = bit32.band(H[8] + h, 0xFFFFFFFF)
end

local function sha256Raw(msg: string): string
	local len = #msg
	local padZero = (56 - ((len + 1) % 64)) % 64
	local bitLen = len * 8
	local hi = math.floor(bitLen / TWO_32)
	local lo = bitLen % TWO_32
	local padded = msg .. "\128" .. string.rep("\0", padZero) .. u32ToBytes(hi) .. u32ToBytes(lo)

	SHA_H[1], SHA_H[2], SHA_H[3], SHA_H[4] = 0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a
	SHA_H[5], SHA_H[6], SHA_H[7], SHA_H[8] = 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19

	for pos = 1, #padded, 64 do
		for t = 1, 16 do
			local o = pos + (t - 1) * 4
			local b1, b2, b3, b4 = string.byte(padded, o, o + 3)
			SHA_W[t] = bit32.bor(
				bit32.bor(bit32.lshift(b1, 24), bit32.lshift(b2, 16)),
				bit32.bor(bit32.lshift(b3, 8), b4)
			)
		end
		sha256CompressWords(SHA_H, SHA_W)
	end

	return u32ToBytes(SHA_H[1]) .. u32ToBytes(SHA_H[2]) .. u32ToBytes(SHA_H[3]) .. u32ToBytes(SHA_H[4])
		.. u32ToBytes(SHA_H[5]) .. u32ToBytes(SHA_H[6]) .. u32ToBytes(SHA_H[7]) .. u32ToBytes(SHA_H[8])
end

local function sha256Hex(msg: string): string
	local raw = sha256Raw(msg)
	local out = table.create(32)
	for i = 1, 32 do
		out[i] = string.format("%02x", string.byte(raw, i))
	end
	return table.concat(out)
end

local function hmacSha256Hex(key: string, msg: string): string
	if #key > 64 then
		key = sha256Raw(key)
	end
	local kLen = #key
	for i = 1, kLen do
		local kb = string.byte(key, i)
		HMAC_IPAD[i] = string.char(bit32.bxor(kb, 0x36))
		HMAC_OPAD[i] = string.char(bit32.bxor(kb, 0x5c))
	end
	for i = kLen + 1, 64 do
		HMAC_IPAD[i] = "6"
		HMAC_OPAD[i] = "\\"
	end
	local inner = sha256Raw(table.concat(HMAC_IPAD) .. msg)
	local raw = sha256Raw(table.concat(HMAC_OPAD) .. inner)
	local out = table.create(32)
	for i = 1, 32 do
		out[i] = string.format("%02x", string.byte(raw, i))
	end
	return table.concat(out)
end

-- ============================================================================
-- Delta Executor Hardware / Thermal Optimization (Prevents Big-Core Throttling)
-- ============================================================================
local function applyDeltaHardwareTuning()
	if CONFIG.Disable3DRendering then
		pcall(function()
			RunService:Set3dRenderingEnabled(false)
		end)
	end
	if CONFIG.StripEffectsForThermals then
		pcall(function()
			settings().Rendering.QualityLevel = Enum.QualityLevel.Level01
		end)
		pcall(function()
			Lighting.GlobalShadows = false
			Lighting.FogEnd = 100
		end)
	end
	if type(setfpscap) == "function" and CONFIG.ExecutorFpsCap > 0 then
		pcall(setfpscap, CONFIG.ExecutorFpsCap)
	end
end

-- ============================================================================
-- Persistent Device Identity + Client JSON Profile Storage
-- ============================================================================
local DEVICE_ID_FILE = "ds_bridge_device_id.txt"
local deviceType = (UserInputService.TouchEnabled and not UserInputService.KeyboardEnabled) and "MOB" or "PC"
local deviceId: string

if getgenv and type(getgenv().SILENT_DEVICE_ID) == "string" and getgenv().SILENT_DEVICE_ID ~= "" then
	deviceId = getgenv().SILENT_DEVICE_ID
else
	local okFile, savedId = pcall(function()
		if type(isfile) == "function" and type(readfile) == "function" and isfile(DEVICE_ID_FILE) then
			return trimStr(readfile(DEVICE_ID_FILE)):gsub("[^%w_%.%-:]", ""):sub(1, 48)
		end
		return ""
	end)
	if okFile and type(savedId) == "string" and #savedId >= 6 then
		deviceId = savedId
	else
		local lp = Players.LocalPlayer
		local uid = lp and tostring(lp.UserId) or "0"
		local okCid, cid = pcall(function()
			return game:GetService("RbxAnalyticsService"):GetClientId()
		end)
		local rawCid = (okCid and type(cid) == "string") and cid:gsub("[^%w]", ""):sub(1, 10) or ""
		if rawCid == "" then
			rawCid = tostring(math.random(100000, 999999))
		end
		deviceId = (deviceType .. "_" .. uid .. "_" .. rawCid):sub(1, 48)
		if uid ~= "0" then
			pcall(function()
				if type(writefile) == "function" then
					writefile(DEVICE_ID_FILE, deviceId)
				end
			end)
		end
	end
	if getgenv then
		getgenv().SILENT_DEVICE_ID = deviceId
	end
end

local function loadSavedPerfProfile(): { [string]: any }?
	local ok, data = pcall(function()
		if type(isfile) == "function" and type(readfile) == "function" and isfile(CONFIG.PerfProfileFile) then
			local raw = trimStr(readfile(CONFIG.PerfProfileFile))
			if raw ~= "" then
				local parsed = HttpService:JSONDecode(raw)
				if type(parsed) == "table" then
					return parsed
				end
			end
		end
		return nil
	end)
	if ok and type(data) == "table" then
		return data
	end
	return nil
end

local function savePerfProfileJson(tbl: { [string]: any }): boolean
	local ok = pcall(function()
		if type(writefile) == "function" then
			writefile(CONFIG.PerfProfileFile, HttpService:JSONEncode(tbl))
		end
	end)
	return ok
end

-- ============================================================================
-- Module 1 Loader (YespowerTide.luau): Local Repo -> GitHub Raw -> Disk Cache
-- ============================================================================
local function loadKernelModuleSource(): (string?, any?)
	local src: string? = nil

	-- 1. Try local repo file first if executing from workspace/repo folder
	local okLocal, localSrc = pcall(function()
		if type(isfile) == "function" and type(readfile) == "function" and isfile("YespowerTide.luau") then
			return readfile("YespowerTide.luau")
		end
		return nil
	end)
	if okLocal and type(localSrc) == "string" and #localSrc > 2000 then
		src = localSrc
	end

	-- 2. Fetch latest YespowerTide.luau from GitHub Raw if configured
	if not src and type(REQ_FUNC) == "function" and trimStr(CONFIG.KernelModuleUrl) ~= "" then
		local kUrl = trimStr(CONFIG.KernelModuleUrl)
		if CONFIG.ConfigCacheBust then
			local sep = kUrl:find("?", 1, true) and "&" or "?"
			kUrl = kUrl .. sep .. "cb=" .. tostring(math.floor(os.time()))
		end
		local okReq, res = pcall(REQ_FUNC, {
			Url = kUrl,
			Method = "GET",
			Headers = { ["Accept"] = "text/plain", ["Cache-Control"] = "no-cache" },
		})
		if okReq and type(res) == "table" and res.StatusCode == 200 and type(res.Body) == "string" and #res.Body > 2000 then
			local trimmed = trimStr(res.Body)
			if trimmed:sub(1, 1) ~= "<" then
				src = res.Body
				pcall(function()
					if type(writefile) == "function" then
						writefile(CONFIG.KernelCacheFile, res.Body)
					end
				end)
			end
		end
	end

	-- 3. Fallback to cached kernel file on disk
	if not src then
		local okCache, cachedSrc = pcall(function()
			if type(isfile) == "function" and type(readfile) == "function" and isfile(CONFIG.KernelCacheFile) then
				return readfile(CONFIG.KernelCacheFile)
			end
			return nil
		end)
		if okCache and type(cachedSrc) == "string" and #cachedSrc > 2000 then
			src = cachedSrc
		end
	end

	if not src then
		return nil, nil
	end

	local loaderFn = loadstring
	if type(loaderFn) ~= "function" then
		return nil, nil
	end
	local fn, compileErr = loaderFn(src)
	if type(fn) ~= "function" then
		debugLog("Kernel compile error: " .. tostring(compileErr))
		return nil, nil
	end
	local okRun, mod = pcall(fn)
	if not okRun or type(mod) ~= "table" then
		debugLog("Kernel init error: " .. tostring(mod))
		return nil, nil
	end
	return src, mod
end

-- ============================================================================
-- Event-Driven Signals
-- ============================================================================
local benchDoneEvent = Instance.new("BindableEvent")
local netWakeEvent = Instance.new("BindableEvent")
local mineWakeEvent = Instance.new("BindableEvent")
local benchCompleted = false

local function waitForBenchmarkGate()
	if benchCompleted or not isActive() then
		return
	end
	local co = coroutine.running()
	local conn: RBXScriptConnection? = nil
	conn = benchDoneEvent.Event:Connect(function()
		if conn then conn:Disconnect(); conn = nil end
		if coroutine.status(co) == "suspended" then
			task.spawn(co)
		end
	end)
	if not benchCompleted and isActive() then
		coroutine.yield()
	elseif conn then
		conn:Disconnect(); conn = nil
	end
end

local function releaseBenchmarkGate()
	benchCompleted = true
	pcall(function() benchDoneEvent:Fire() end)
end

local function wakeNetwork()
	netWakeEvent:Fire()
end

local function wakeMining()
	mineWakeEvent:Fire()
end

local function waitEventWithTimeout(ev: BindableEvent, maxSec: number)
	if not isActive() or maxSec <= 0 then
		return
	end
	local resumed = false
	local co = coroutine.running()
	local conn: RBXScriptConnection? = nil
	local timerThread: thread? = nil

	conn = ev.Event:Connect(function()
		if not resumed then
			resumed = true
			if conn then conn:Disconnect(); conn = nil end
			if timerThread then pcall(task.cancel, timerThread); timerThread = nil end
			if coroutine.status(co) == "suspended" then task.spawn(co) end
		end
	end)

	timerThread = task.delay(maxSec, function()
		if not resumed then
			resumed = true
			if conn then conn:Disconnect(); conn = nil end
			timerThread = nil
			if coroutine.status(co) == "suspended" then task.spawn(co) end
		end
	end)

	coroutine.yield()
end

if getgenv then
	getgenv().SILENT_BRIDGE_CLEANUP = function()
		if CONFIG.Disable3DRendering then
			pcall(function() RunService:Set3dRenderingEnabled(true) end)
		end
		pcall(function() benchDoneEvent:Fire() end)
		pcall(function() netWakeEvent:Fire() end)
		pcall(function() mineWakeEvent:Fire() end)
		pcall(function() benchDoneEvent:Destroy() end)
		pcall(function() netWakeEvent:Destroy() end)
		pcall(function() mineWakeEvent:Destroy() end)
	end
end

-- ============================================================================
-- Shared Runtime State & Full 1-Core Minimum Takeover Scheduler
-- ============================================================================
local bridgeOnline = false
local poolOnline = false
local globalPaused = false
local currentPoolId = ""
local currentJob: { [string]: any }? = nil
local currentJobVersion = 0
local needLease = false
local exhaustedLeaseId = -1
local exhaustedSlotFlags: { [number]: boolean } = {}
local exhaustedSlotCount = 0

local pendingHashes = 0
local pendingHits = 0
local pendingShares: { { jobId: string, nonce: string, result: string } } = {}
local liveRateHps = 0

local currentFps = 60
local emaDt = 0.01667
local baselineFpsGlobal = 60
local engineFrameSecGlobal = 0.004
local effectiveTargetFps = CONFIG.TargetFps
local calibratedMaxSliceSec = CONFIG.MaxSliceSec
local fullCoreSliceSec = CONFIG.FullCoreTargetSliceSec
local adaptiveSliceSec = CONFIG.MinSliceSec
local softCeilingSlice: number? = nil
local softCeilingSetAt = 0
local vsyncCliffDetected = false
local isPausedByFps = false
local isMiningActive = false
local spikeCooldownUntil = 0
local rampHoldoffUntil = 0
local lastRampAt = 0
local fastWarmupUntil = 0
local thermalScale = 1.0
local thermalThrottleUntil = 0
local thermalDownscaleCount = 0
local fpsConn: RBXScriptConnection? = nil

local parallelMode = false
local bootedWorkerCores = 1
local activeWorkerCores = 1
local sharedState: any = nil
local activePerfProfile: { [string]: any }? = nil

local function computeEffectiveTargetFps(baseFps: number): number
	if baseFps >= (CONFIG.TargetFps + 1.5) then
		return CONFIG.TargetFps
	end
	return math.clamp(math.floor(baseFps * 0.88 * 10) / 10, 20.0, CONFIG.TargetFps)
end

local function computeCalibratedCeiling(baseFps: number, engSec: number, effTargetFps: number): number
	if baseFps >= (CONFIG.TargetFps + 5.0) then
		return CONFIG.MaxSliceSec
	end
	local frameBudget = 1.0 / math.max(effTargetFps, 15.0)
	local headroom = math.max(CONFIG.MinSliceSec, frameBudget - math.max(engSec, 0.0012) - 0.0008)
	return math.clamp(headroom, CONFIG.MinSliceSec, CONFIG.MaxSliceSec)
end

local function getPlayableSchedule(fps: number): (number, number, number, string)
	-- Full-core minimum takeover mode: guaranteed 1 full core minimum at ~97-99% duty cycle
	if CONFIG.TakeoverMode == "full_core" then
		local slice = math.clamp(fullCoreSliceSec, CONFIG.FullCoreMinSliceSec, CONFIG.FullCoreMaxSliceSec)
		local pct = math.clamp(math.round((slice / (slice + math.max(engineFrameSecGlobal, 0.002))) * 100), 90, 99)
		return slice, 0, pct, "FULL_CORE"
	end

	-- Optional FPS-governed mode (if switched remotely via GitHub Config)
	if isPausedByFps or fps <= CONFIG.PauseBelowFps then
		return 0, 0, 0, "FPS_PAUSED"
	elseif os.clock() < spikeCooldownUntil then
		return CONFIG.LowFpsSliceSec, 1, 4, "THROTTLED"
	elseif fps < 14 then
		return math.min(adaptiveSliceSec, CONFIG.LowFpsSliceSec), 1, 5, "THROTTLED"
	elseif fps < 22 and baselineFpsGlobal >= 26 then
		return math.clamp(adaptiveSliceSec, CONFIG.LowFpsSliceSec, math.max(CONFIG.MinSliceSec, 0.0016)), 1, 8, "THROTTLED"
	else
		local maxAllowed = math.min(CONFIG.MaxSliceSec, calibratedMaxSliceSec) * thermalScale
		local slice = math.clamp(adaptiveSliceSec, CONFIG.LowFpsSliceSec, math.max(CONFIG.LowFpsSliceSec, maxAllowed))
		local frameRef = math.max(emaDt, 0.01667)
		local pct = math.clamp(math.round((slice / frameRef) * 100), 2, 95)
		local state = (fps < (effectiveTargetFps - 3.0) and slice <= (CONFIG.MinSliceSec * 1.15)) and "THROTTLED" or "MINING"
		return slice, 0, pct, state
	end
end

local function syncSharedBudgetNow()
	if not parallelMode or not sharedState then
		return
	end
	local sliceBudgetSec, frameSkip = getPlayableSchedule(currentFps)
	local jobLeaseId = currentJob and (currentJob.leaseId or 0) or -1
	local allExhausted = (jobLeaseId == exhaustedLeaseId) and (exhaustedSlotCount >= activeWorkerCores)
	local canRun = bridgeOnline and poolOnline and (not globalPaused) and (sliceBudgetSec > 0) and (currentJob ~= nil) and (not allExhausted)

	sharedState.activeWorkers = activeWorkerCores
	if canRun then
		sharedState.active = 1
		sharedState.sliceBudgetSec = sliceBudgetSec
		sharedState.frameSkip = frameSkip
	else
		sharedState.active = 0
		sharedState.sliceBudgetSec = 0
	end
	SharedTable.increment(sharedState, "ctrlEpoch", 1)
end

do
	local frames = 0
	local lastTick = os.clock()
	local spikeWindowStart = lastTick
	local spikeCount = 0
	local worstDtInWindow = 0
	local resumeHoldTicks = 0
	local cleanHoldTicks = 0
	local cleanStreakStart = 0
	local prevWindowFps = 60

	fpsConn = RunService.RenderStepped:Connect(function(dt: number)
		if not isActive() then
			if fpsConn then fpsConn:Disconnect(); fpsConn = nil end
			return
		end

		local clampedDt = math.clamp(dt, 0.001, 2.0)
		local dtAlpha = (clampedDt > emaDt) and 0.35 or 0.08
		emaDt = emaDt + dtAlpha * (clampedDt - emaDt)
		if clampedDt > worstDtInWindow then
			worstDtInWindow = clampedDt
		end

		local now = os.clock()
		frames = frames + 1
		local elapsed = now - lastTick

		if CONFIG.TakeoverMode == "full_core" then
			if elapsed >= 0.40 then
				local instFps = frames / elapsed
				frames = 0
				lastTick = now
				currentFps = currentFps + 0.30 * (instFps - currentFps)
				worstDtInWindow = 0
			end
			return
		end

		if isMiningActive then
			local spikeThresh = math.max(CONFIG.LagSpikeDtSec, emaDt * 2.4)
			if clampedDt > spikeThresh then
				spikeCooldownUntil = now + CONFIG.LagSpikeCooldownSec
				rampHoldoffUntil = now + 1.5
				spikeCount = spikeCount + 1
				cleanHoldTicks = 0
				cleanStreakStart = 0
				adaptiveSliceSec = math.max(CONFIG.LowFpsSliceSec, adaptiveSliceSec * 0.68)
				syncSharedBudgetNow()
			end
		end

		if (now - spikeWindowStart) >= 10 then
			if spikeCount >= 4 then
				thermalScale = math.max(0.55, thermalScale * 0.80)
				thermalThrottleUntil = now + 15
				thermalDownscaleCount = thermalDownscaleCount + 1
				if bootedWorkerCores > 1 and activeWorkerCores > CONFIG.MinCores then
					activeWorkerCores = math.max(CONFIG.MinCores, activeWorkerCores - 1)
				end
			elseif now > thermalThrottleUntil then
				thermalScale = math.min(1.0, thermalScale + 0.12)
			end
			spikeCount = 0
			spikeWindowStart = now
		end

		if elapsed >= 0.30 then
			local instFps = frames / elapsed
			frames = 0
			lastTick = now

			local fAlpha = (instFps < currentFps) and 0.40 or 0.18
			currentFps = currentFps + fAlpha * (instFps - currentFps)

			if not isMiningActive then
				prevWindowFps = instFps
				worstDtInWindow = 0
				return
			end

			local effTarget = effectiveTargetFps
			local holdLow = math.max(CONFIG.ResumeAtFps + 1, effTarget - 0.8)

			if not isPausedByFps and currentFps <= CONFIG.PauseBelowFps then
				isPausedByFps = true
				resumeHoldTicks = 0; cleanHoldTicks = 0; cleanStreakStart = 0
				adaptiveSliceSec = CONFIG.LowFpsSliceSec
				activeWorkerCores = CONFIG.MinCores
				syncSharedBudgetNow()
			elseif isPausedByFps then
				if currentFps >= CONFIG.ResumeAtFps then
					resumeHoldTicks = resumeHoldTicks + 1
					if resumeHoldTicks >= 2 then
						isPausedByFps = false
						resumeHoldTicks = 0
						local resumeTarget = softCeilingSlice and (softCeilingSlice * 0.65) or (CONFIG.MinSliceSec * 1.8)
						adaptiveSliceSec = math.clamp(resumeTarget, CONFIG.MinSliceSec, math.min(CONFIG.MaxSliceSec, calibratedMaxSliceSec) * thermalScale)
						rampHoldoffUntil = now + 1.2
						syncSharedBudgetNow()
					end
				else
					resumeHoldTicks = 0
				end
			elseif now >= spikeCooldownUntil then
				local effectiveMax = math.min(CONFIG.MaxSliceSec, calibratedMaxSliceSec) * thermalScale
				local effectiveMin = (currentFps < 22 and baselineFpsGlobal >= 26) and CONFIG.LowFpsSliceSec or CONFIG.MinSliceSec

				if currentFps >= effTarget then
					local cleanWindow = worstDtInWindow < math.max(0.055, emaDt * 2.15)
					if cleanWindow then
						if cleanStreakStart == 0 then cleanStreakStart = now end
						cleanHoldTicks = cleanHoldTicks + 1
						local decayNeed = vsyncCliffDetected and CONFIG.SoftCeilingDecaySec or 3.5
						if softCeilingSlice and (now - softCeilingSetAt) >= decayNeed and (now - cleanStreakStart) >= 2.5 then
							if vsyncCliffDetected then
								softCeilingSlice = math.min(effectiveMax, softCeilingSlice * 1.03)
								softCeilingSetAt = now
							else
								softCeilingSlice = nil
							end
						end
						if bootedWorkerCores > activeWorkerCores and thermalScale >= 0.88 and cleanHoldTicks >= 3 then
							activeWorkerCores = math.min(bootedWorkerCores, activeWorkerCores + 1)
							cleanHoldTicks = 0
							syncSharedBudgetNow()
						end
					else
						cleanHoldTicks = 0
						cleanStreakStart = 0
					end

					local rampPeriod = (now < fastWarmupUntil) and 0.28 or CONFIG.RampIntervalSec
					if cleanWindow and now >= rampHoldoffUntil and (now - lastRampAt) >= rampPeriod then
						local excessFps = currentFps - effTarget
						local excessRatio = math.clamp(excessFps / math.max(effTarget, 1.0), 0.02, 1.50)
						local step: number
						if softCeilingSlice and adaptiveSliceSec >= (softCeilingSlice * 0.92) then
							step = 0.00022 + excessRatio * 0.00040
						elseif excessFps >= 12.0 then
							step = 0.00105 + excessRatio * 0.00135
						elseif excessFps >= 4.0 then
							step = 0.00050 + excessRatio * 0.00100
						else
							step = 0.00025 + excessRatio * 0.00065
						end
						if now < fastWarmupUntil then
							step = step * 1.50
						end
						local nextSlice = math.clamp(adaptiveSliceSec + step, effectiveMin, effectiveMax)
						if nextSlice ~= adaptiveSliceSec then
							adaptiveSliceSec = nextSlice
							lastRampAt = now
							syncSharedBudgetNow()
						end
					end
				elseif currentFps < holdLow then
					cleanHoldTicks = 0
					cleanStreakStart = 0
					if prevWindowFps >= 55.0 and instFps <= 34.0 and baselineFpsGlobal >= 56.0 and baselineFpsGlobal <= 63.0 then
						vsyncCliffDetected = true
					end
					if adaptiveSliceSec > (CONFIG.MinSliceSec * 1.15) then
						softCeilingSlice = adaptiveSliceSec * 0.93
						softCeilingSetAt = now
					end
					local errRatio = math.clamp((effTarget - currentFps) / math.max(effTarget, 1.0), 0.05, 0.60)
					local cut = math.max(0.00025, adaptiveSliceSec * errRatio * 0.62)
					adaptiveSliceSec = math.max(effectiveMin, adaptiveSliceSec - cut)
					rampHoldoffUntil = now + 1.5
					if bootedWorkerCores > 1 and activeWorkerCores > CONFIG.MinCores and adaptiveSliceSec <= (effectiveMin * 1.25) and currentFps < (effTarget - 5.0) then
						activeWorkerCores = math.max(CONFIG.MinCores, activeWorkerCores - 1)
					end
					syncSharedBudgetNow()
				end
			end

			prevWindowFps = instFps
			worstDtInWindow = 0
		end
	end)
	if getgenv then
		getgenv().SILENT_BRIDGE_FPS_CONN = fpsConn
	end
end

-- ============================================================================
-- GitHub Raw Config Loader
-- ============================================================================
local lastConfigFetchAt = -999

local function applyConfigRecalibration()
	effectiveTargetFps = computeEffectiveTargetFps(baselineFpsGlobal)
	CONFIG.TargetDeadbandLowFps = math.max(CONFIG.ResumeAtFps + 1, effectiveTargetFps - 0.8)
	CONFIG.BoostAboveFps = effectiveTargetFps
	calibratedMaxSliceSec = computeCalibratedCeiling(baselineFpsGlobal, engineFrameSecGlobal, effectiveTargetFps)
	adaptiveSliceSec = math.clamp(adaptiveSliceSec, CONFIG.MinSliceSec, math.min(CONFIG.MaxSliceSec, calibratedMaxSliceSec))
	bootedWorkerCores = math.min(bootedWorkerCores, CONFIG.MaxCores)
	activeWorkerCores = math.clamp(activeWorkerCores, CONFIG.MinCores, CONFIG.MaxCores)
	if parallelMode and sharedState then
		sharedState.activeWorkers = activeWorkerCores
		syncSharedBudgetNow()
	end
end

local function fetchRemoteConfig(force: boolean): (boolean, boolean)
	if type(REQ_FUNC) ~= "function" then return false, false end
	local rawCfgUrl = trimStr(CONFIG.ConfigRawUrl)
	if rawCfgUrl == "" then return false, false end

	local now = os.clock()
	if not force and (now - lastConfigFetchAt) < CONFIG.ConfigMinRefreshIntervalSec then
		return false, false
	end
	lastConfigFetchAt = now

	local reqUrl = rawCfgUrl
	if CONFIG.ConfigCacheBust then
		local sep = reqUrl:find("?", 1, true) and "&" or "?"
		reqUrl = reqUrl .. sep .. "cb=" .. tostring(math.floor(os.time())) .. "_" .. tostring(math.random(1000, 9999))
	end

	local ok, res = pcall(REQ_FUNC, {
		Url = reqUrl,
		Method = "GET",
		Headers = { ["Accept"] = "application/json", ["Cache-Control"] = "no-cache" },
	})
	if not ok or type(res) ~= "table" or res.StatusCode ~= 200 or type(res.Body) ~= "string" then
		return false, false
	end

	local trimmedBody = trimStr(res.Body)
	if trimmedBody == "" or trimmedBody:sub(1, 1) == "<" then return false, false end

	local decOk, data = pcall(function() return HttpService:JSONDecode(trimmedBody) end)
	if not decOk or type(data) ~= "table" then return false, false end

	local newUrl = normalizeHttpUrl(data.bridgeUrl or data.BridgeUrl or data.url or data.Url)
	local newKey = trimStr(data.bridgeKey or data.BridgeKey or data.pass or data.Pass or data.key or data.Key)
	if not newUrl or newKey == "" then return false, false end

	local changed = (newUrl ~= CONFIG.BridgeUrl) or (newKey ~= CONFIG.BridgeKey)
	CONFIG.BridgeUrl = newUrl
	CONFIG.BridgeKey = newKey

	local newKernelUrl = normalizeHttpUrl(data.kernelUrl or data.KernelModuleUrl)
	if newKernelUrl then CONFIG.KernelModuleUrl = newKernelUrl end

	local hb = tonumber(data.heartbeatSec or data.HeartbeatSec)
	if hb then CONFIG.HeartbeatSec = math.clamp(hb, 2, 25) end
	local rd = tonumber(data.retryDelaySec or data.RetryDelaySec)
	if rd then
		CONFIG.RetryDelaySec = math.clamp(rd, 2, 60)
		CONFIG.ConfigMinRefreshIntervalSec = math.max(1, CONFIG.RetryDelaySec - 1)
	end
	local tMode = trimStr(data.takeoverMode or data.TakeoverMode):lower()
	if tMode == "full_core" or tMode == "fps_governed" then
		CONFIG.TakeoverMode = tMode
	end
	local fcSlice = tonumber(data.fullCoreSliceSec or data.FullCoreSliceSec)
	if fcSlice then
		fullCoreSliceSec = math.clamp(fcSlice, CONFIG.FullCoreMinSliceSec, CONFIG.FullCoreMaxSliceSec)
	end
	local sweepSec = tonumber(data.benchCoreSweepSec or data.BenchCoreSweepSec)
	if sweepSec then
		CONFIG.BenchCoreSweepSec = math.clamp(sweepSec, 0.25, 300.0)
	end
	if type(data.disable3DRendering) == "boolean" then
		CONFIG.Disable3DRendering = data.disable3DRendering
	elseif type(data.Disable3DRendering) == "boolean" then
		CONFIG.Disable3DRendering = data.Disable3DRendering
	end
	local pFps = tonumber(data.pauseBelowFps or data.PauseBelowFps)
	if pFps then CONFIG.PauseBelowFps = math.clamp(pFps, 1, 30) end
	local rFps = tonumber(data.resumeAtFps or data.ResumeAtFps)
	if rFps then CONFIG.ResumeAtFps = math.clamp(rFps, CONFIG.PauseBelowFps + 1, 60) end
	local tFps = tonumber(data.targetFps or data.TargetFps or data.boostAboveFps or data.BoostAboveFps)
	if tFps then CONFIG.TargetFps = math.clamp(tFps, 20, 120) end
	local maxSlice = tonumber(data.maxSliceSec or data.MaxSliceSec)
	if maxSlice then
		CONFIG.MaxSliceSec = math.clamp(maxSlice, 0.0005, 0.032)
		CONFIG.MinSliceSec = math.min(CONFIG.MinSliceSec, CONFIG.MaxSliceSec)
	end
	local minSlice = tonumber(data.minSliceSec or data.MinSliceSec)
	if minSlice then CONFIG.MinSliceSec = math.clamp(minSlice, 0.0003, CONFIG.MaxSliceSec) end
	local rampInt = tonumber(data.rampIntervalSec or data.RampIntervalSec)
	if rampInt then CONFIG.RampIntervalSec = math.clamp(rampInt, 0.25, 5.0) end
	local minC = tonumber(data.minCores or data.MinCores)
	if minC then CONFIG.MinCores = math.clamp(math.floor(minC), 1, 6) end
	local maxC = tonumber(data.maxCores or data.MaxCores)
	if maxC then CONFIG.MaxCores = math.clamp(math.floor(maxC), CONFIG.MinCores, 6) end
	if type(data.debug) == "boolean" then CONFIG.Debug = data.debug elseif type(data.Debug) == "boolean" then CONFIG.Debug = data.Debug end

	applyConfigRecalibration()
	debugLog("GitHub config synced -> " .. CONFIG.BridgeUrl .. (changed and " [UPDATED]" or ""))
	return true, changed
end

-- ============================================================================
-- Clock Sync + HMAC-Signed HTTP Helpers
-- ============================================================================
local clockOffset = 0
local lastClockSyncAt = 0
local nonceCounter = 0

local function makeNonce(): string
	nonceCounter = nonceCounter + 1
	return tostring(myRunId) .. "_" .. tostring(math.random(100000, 999999)) .. "_" .. tostring(nonceCounter) .. "_" .. tostring(math.floor(os.clock() * 1000) % 100000)
end

local function syncBridgeClock(): boolean
	if type(REQ_FUNC) ~= "function" then return false end
	local ok, res = pcall(REQ_FUNC, {
		Url = CONFIG.BridgeUrl .. "/time",
		Method = "GET",
		Headers = { ["Accept"] = "application/json", ["X-Pinggy-No-Screen"] = "true" },
	})
	if not ok or type(res) ~= "table" or res.StatusCode ~= 200 or type(res.Body) ~= "string" then return false end
	local bodyTrim = trimStr(res.Body)
	if bodyTrim == "" or bodyTrim:sub(1, 1) == "<" then return false end
	local decOk, data = pcall(function() return HttpService:JSONDecode(bodyTrim) end)
	if decOk and type(data) == "table" and data.ok and type(data.serverTime) == "number" then
		clockOffset = math.floor(data.serverTime) - math.floor(os.time())
		lastClockSyncAt = os.clock()
		return true
	end
	return false
end

local function httpCall(method: string, endpoint: string, bodyTable: any): (boolean, any)
	if type(REQ_FUNC) ~= "function" then return false, nil end
	local bodyStr = ""
	if bodyTable ~= nil then
		local encOk, enc = pcall(function() return HttpService:JSONEncode(bodyTable) end)
		if not encOk then return false, nil end
		bodyStr = enc
	end

	local signPath = endpoint:match("^([^?]+)") or endpoint
	local function sendOnce()
		local tsStr = tostring(math.floor(os.time()) + clockOffset)
		local nonce = makeNonce()
		local payloadToSign = method .. "\n" .. signPath .. "\n" .. tsStr .. "\n" .. nonce .. "\n" .. bodyStr
		local sigHex = hmacSha256Hex(CONFIG.BridgeKey, payloadToSign)
		local headers = {
			["Accept"] = "application/json",
			["X-Pinggy-No-Screen"] = "true",
			["X-Bridge-Ts"] = tsStr,
			["X-Bridge-Nonce"] = nonce,
			["X-Bridge-Sig"] = sigHex,
		}
		if bodyStr ~= "" then headers["Content-Type"] = "application/json" end
		return pcall(REQ_FUNC, {
			Url = CONFIG.BridgeUrl .. endpoint,
			Method = method,
			Headers = headers,
			Body = bodyStr ~= "" and bodyStr or nil,
		})
	end

	local ok, res = sendOnce()
	if not ok or type(res) ~= "table" or type(res.Body) ~= "string" then return false, nil end
	if res.StatusCode == 401 then
		if syncBridgeClock() then
			ok, res = sendOnce()
			if not ok or type(res) ~= "table" or type(res.Body) ~= "string" then return false, nil end
		else
			return false, nil
		end
	end
	if res.StatusCode ~= 200 then return false, nil end
	local bodyTrim = trimStr(res.Body)
	if bodyTrim == "" or bodyTrim:sub(1, 1) == "<" then return false, nil end
	local decOk, data = pcall(function() return HttpService:JSONDecode(bodyTrim) end)
	if decOk and type(data) == "table" and data.ok then return true, data end
	return false, nil
end

local startupPrinted = false
local function reportStartupOnce(connectedOk: boolean)
	if startupPrinted or not isActive() then return end
	startupPrinted = true
	print(connectedOk and "DSgood" or "DSbad")
end

-- ============================================================================
-- Delta Actor Discovery (getactors + getallactors)
-- ============================================================================
local function collectCandidateActors(): { any }
	local out: { any } = {}
	local seen: { [any]: boolean } = {}
	local function addList(list: any)
		if type(list) ~= "table" then return end
		for _, act in ipairs(list) do
			if act ~= nil and not seen[act] then
				seen[act] = true
				table.insert(out, act)
			end
		end
	end
	if type(getactors) == "function" then
		local ok, res = pcall(getactors)
		if ok then addList(res) end
	end
	if #out < CONFIG.MaxCores and type(getallactors) == "function" then
		local okAll, resAll = pcall(getallactors)
		if okAll then addList(resAll) end
	end
	return out
end

-- ============================================================================
-- Parallel Actor Boot + Big-Core Sweep (2 -> 3 -> 4..6) + VSync-Immune Probe
-- ============================================================================
local sharedKey = "DS_TIDE_SHARED_" .. tostring(myRunId)
local commEvents: { any } = {}

local function bootAndSweepActors(
	kernelSource: string,
	actors: { any },
	secPerStep: number,
	secPerSalsa: number,
	selectedKernel: string,
	exactWeight: number,
	singleCoreHps: number,
	maxBatchSteps: number,
	savedOptimalCores: number?,
	skipSweep: boolean
): (boolean, any, { string }, { RBXScriptConnection }, number, number, { any }, number)
	if #actors <= 0 or type(run_on_actor) ~= "function" or type(create_comm_channel) ~= "function" then
		return false, nil, {}, {}, 1, singleCoreHps, {}, 1
	end
	local okReg, SharedTableRegistry = pcall(game.GetService, game, "SharedTableRegistry")
	if type(SharedTable) ~= "table" or not okReg or not SharedTableRegistry then
		return false, nil, {}, {}, 1, singleCoreHps, {}, 1
	end

	local maxTryCores = skipSweep and math.clamp(savedOptimalCores or 1, CONFIG.MinCores, math.min(CONFIG.MaxCores, #actors))
		or math.clamp(CONFIG.MaxCores, CONFIG.MinCores, math.min(6, #actors))

	local initTable: { [string]: any } = {
		runId = myRunId,
		ctrlEpoch = 1,
		jobEpoch = 1,
		active = 0,
		activeWorkers = 1,
		sliceBudgetSec = 0,
		frameSkip = 0,
		jobVer = 0,
		leaseId = 0,
		cleanJobs = 1,
		nextNonce = 0,
		nonceEnd = 0,
		chunkSize = 64,
		kernelMode = (selectedKernel == "unrolled") and 1 or 0,
		maxBatchSteps = maxBatchSteps,
		jobId = "",
		blob = "",
		target = "",
		hits = 0,
		initSecPerStep = secPerStep,
		initSecPerSalsa = secPerSalsa,
		benchMode = 0,
		benchGen = 0,
		benchActiveW = 1,
		benchSliceSec = CONFIG.BenchCoreSliceSec,
	}
	for k = 1, 6 do
		local ks = tostring(k)
		initTable["h_" .. ks] = 0
		initTable["s_" .. ks] = 0
		initTable["bs_" .. ks] = 0
		initTable["bt_" .. ks] = 0
	end
	local maxCandidates = math.min(#actors, 16)
	for i = 1, maxCandidates do
		initTable["slot_" .. tostring(i)] = 0
	end

	local okSt, st = pcall(function()
		local tbl = SharedTable.new(initTable)
		SharedTableRegistry:SetSharedTable(sharedKey, tbl)
		return tbl
	end)
	if not okSt or not st then
		return false, nil, {}, {}, 1, singleCoreHps, {}, 1
	end

	local readySlots: { string } = {}
	local slotByKey: { [string]: number } = {}
	local connByKey: { [string]: RBXScriptConnection } = {}
	local conns: { RBXScriptConnection } = {}
	local readyWaitCo: thread? = nil
	local actorIdx = 1

	local function launchNextBatch(targetReady: number): number
		local launched = 0
		while actorIdx <= maxCandidates and (#readySlots + launched) < targetReady and isActive() do
			local actor = actors[actorIdx]
			local slotKey = "slot_" .. tostring(actorIdx)
			actorIdx = actorIdx + 1
			st[slotKey] = 0
			local okCh, chId, chObj = pcall(create_comm_channel)
			if okCh and chId ~= nil and chObj then
				table.insert(commEvents, chObj)
				local connObj = chObj.Event:Connect(function(kind: string, a: any, b: any, c: any)
					if not isActive() then return end
					if kind == "READY" then
						local sk = tostring(a or "")
						if sk ~= "" and not slotByKey[sk] then
							slotByKey[sk] = #readySlots + 1
							table.insert(readySlots, sk)
							if #readySlots >= targetReady and readyWaitCo and coroutine.status(readyWaitCo) == "suspended" then
								local co = readyWaitCo; readyWaitCo = nil; task.spawn(co)
							end
						end
					elseif kind == "SHARE" then
						if type(a) == "string" and type(b) == "string" and type(c) == "string" and #pendingShares < 16 then
							table.insert(pendingShares, { jobId = a, nonce = b, result = c })
							wakeNetwork()
						end
					elseif kind == "SLOT_EXHAUSTED" then
						local lid = tonumber(a) or -1
						local slotNum = tonumber(b) or 0
						if currentJob and (currentJob.leaseId or 0) == lid then
							if exhaustedLeaseId ~= lid then
								exhaustedLeaseId = lid
								exhaustedSlotFlags = {}
								exhaustedSlotCount = 0
							end
							if slotNum > 0 and not exhaustedSlotFlags[slotNum] then
								exhaustedSlotFlags[slotNum] = true
								exhaustedSlotCount = exhaustedSlotCount + 1
							end
							if not needLease then
								needLease = true
								wakeNetwork()
							end
							if exhaustedSlotCount >= activeWorkerCores then
								wakeMining()
							end
						end
					end
				end)
				connByKey[slotKey] = connObj
				table.insert(conns, connObj)
				local okRun = pcall(run_on_actor, actor, kernelSource, slotKey, sharedKey, myRunId, chId)
				if okRun then launched = launched + 1 end
			end
		end
		return launched
	end

	if launchNextBatch(maxTryCores) == 0 then
		st.active = 0; st.runId = -1
		for _, c in ipairs(conns) do pcall(function() c:Disconnect() end) end
		return false, nil, {}, {}, 1, singleCoreHps, {}, 1
	end

	if #readySlots < maxTryCores then
		readyWaitCo = coroutine.running()
		local tOut = task.delay(0.45, function()
			if readyWaitCo and coroutine.status(readyWaitCo) == "suspended" then
				local co = readyWaitCo; readyWaitCo = nil; task.spawn(co)
			end
		end)
		coroutine.yield()
		readyWaitCo = nil
		pcall(task.cancel, tOut)
	end

	while #readySlots < maxTryCores and actorIdx <= maxCandidates and isActive() do
		if launchNextBatch(maxTryCores) == 0 then break end
		readyWaitCo = coroutine.running()
		local tOut = task.delay(0.30, function()
			if readyWaitCo and coroutine.status(readyWaitCo) == "suspended" then
				local co = readyWaitCo; readyWaitCo = nil; task.spawn(co)
			end
		end)
		coroutine.yield()
		readyWaitCo = nil
		pcall(task.cancel, tOut)
	end

	local readyCount = math.min(#readySlots, maxTryCores)
	if readyCount <= 0 then
		st.active = 0; st.runId = -1
		for _, c in ipairs(conns) do pcall(function() c:Disconnect() end) end
		return false, nil, {}, {}, 1, singleCoreHps, {}, 1
	end

	for idx, sk in ipairs(readySlots) do
		st[sk] = (idx <= readyCount) and idx or -1
	end

	if skipSweep then
		local optimalCores = readyCount
		st.activeWorkers = optimalCores
		SharedTable.increment(st, "ctrlEpoch", 1)
		return true, st, readySlots, conns, optimalCores, singleCoreHps * optimalCores * 0.92, {}, optimalCores
	end

	local sweepResults: { any } = {}
	local optimalCores = 1
	local bestHps = singleCoreHps
	local detectedConcurrency = readyCount

	if isActive() then
		local testSliceSec = math.clamp(CONFIG.BenchCoreSliceSec, 0.015, 0.060)
		st.benchSliceSec = testSliceSec

		-- Warm-up frames for Actor 2.19 MiB buffer fault-in
		st.benchGen = 1
		st.benchActiveW = readyCount
		st.benchMode = 1
		RunService.Heartbeat:Wait()
		RunService.Heartbeat:Wait()

		local cpuHps1 = singleCoreHps
		local startTier = (readyCount >= 2) and 1 or 1
		for k = startTier, readyCount do
			if not isActive() then break end
			for i = 1, readyCount do
				local is = tostring(i)
				st["bs_" .. is] = 0
				st["bt_" .. is] = 0
			end
			st.benchGen = k + 10
			st.benchActiveW = k
			st.benchMode = 1

			local sweepStart = os.clock()
			local sweepFrames = 0
			local worstDt = 0
			local prevT = sweepStart
			while isActive() and (sweepFrames < 4 or (os.clock() - sweepStart) < CONFIG.BenchCoreSweepSec) do
				RunService.Heartbeat:Wait()
				local nowF = os.clock()
				local fdt = nowF - prevT
				prevT = nowF
				if fdt > worstDt then worstDt = fdt end
				sweepFrames = sweepFrames + 1
			end
			local wallElapsed = math.max(os.clock() - sweepStart, 1e-4)
			st.benchMode = 0

			local totalSteps = 0
			local sumCpuSec = 0
			for i = 1, k do
				local is = tostring(i)
				totalSteps = totalSteps + (tonumber(st["bs_" .. is]) or 0)
				sumCpuSec = sumCpuSec + (tonumber(st["bt_" .. is]) or 0)
			end

			local avgActorCpuSec = math.max(sumCpuSec / k, testSliceSec * sweepFrames)
			local fullCoreDuty = 0.975
			local cpuNormBurstHps = (totalSteps / exactWeight) / math.max(avgActorCpuSec, 1e-4)
			local projectedHps = cpuNormBurstHps * fullCoreDuty
			local sweepWallHps = (totalSteps / exactWeight) / wallElapsed

			if k == 1 then cpuHps1 = math.max(cpuNormBurstHps, 1e-6) end
			local scaling = cpuNormBurstHps / math.max(cpuHps1, 1e-6)
			local avgFpsK = sweepFrames / wallElapsed

			table.insert(sweepResults, {
				cores = k,
				totalHps = math.floor(sweepWallHps * 1000 + 0.5) / 1000,
				projectedHps = math.floor(projectedHps * 1000 + 0.5) / 1000,
				scalingFactor = math.floor(scaling * 100 + 0.5) / 100,
				avgFps = math.floor(avgFpsK * 10 + 0.5) / 10,
				worstDtMs = math.floor(worstDt * 10000 + 0.5) / 10,
			})
			debugLog(string.format("Sweep %dC: proj=%.2f H/s (%.2fx) wall=%.2f H/s avgFps=%.1f", k, projectedHps, scaling, sweepWallHps, avgFpsK))

			-- Early stop if adding this tier drops throughput due to L3/SLC cache thrashing or Efficiency core drag
			if k >= 3 and #sweepResults >= 2 then
				local prevProj = sweepResults[#sweepResults - 1].projectedHps
				if projectedHps < (prevProj * 0.98) then
					debugLog(string.format("Sweep peak detected at %dC (%.2f < %.2f); stopping before Efficiency cores", sweepResults[#sweepResults - 1].cores, projectedHps, prevProj))
					break
				end
			end
		end
		st.benchMode = 0

		if #sweepResults > 0 then
			local bestProjHps = sweepResults[1].projectedHps
			optimalCores = 1
			for idx = 2, #sweepResults do
				local r = sweepResults[idx]
				-- Require real throughput gain (>= +3%) and avoid sub-linear LITTLE-core collapse
				if r.projectedHps > (bestProjHps * 1.03) and r.scalingFactor >= (r.cores * 0.55) then
					bestProjHps = r.projectedHps
					optimalCores = r.cores
				end
			end

			-- VSync-immune saturation probe (36ms slices) detects 2/3/4/5-worker thread-pool cap (prevents 2-wave trap)
			if optimalCores >= 3 and readyCount >= 3 and isActive() then
				local probeSlice = 0.036
				st.benchSliceSec = probeSlice

				local function probeWaveTime(kTest: number): number
					for i = 1, kTest do st["bt_" .. tostring(i)] = 0 end
					st.benchGen = 90 + kTest
					st.benchActiveW = kTest
					st.benchMode = 1
					local t0 = os.clock()
					RunService.Heartbeat:Wait()
					RunService.Heartbeat:Wait()
					RunService.Heartbeat:Wait()
					local wall = os.clock() - t0
					st.benchMode = 0
					return wall / 3
				end

				local baseDt = probeWaveTime(2)
				detectedConcurrency = optimalCores
				for kTest = 3, optimalCores do
					local testDt = probeWaveTime(kTest)
					if testDt >= (baseDt * 1.48) and testDt >= (probeSlice * 1.75) then
						detectedConcurrency = kTest - 1
						optimalCores = kTest - 1
						debugLog(string.format("Concurrency cap detected (%dC=%.1fms vs %dC=%.1fms) -> locked %dC", kTest - 1, baseDt * 1000, kTest, testDt * 1000, optimalCores))
						break
					end
				end
			end

			local sel = sweepResults[optimalCores]
			if sel then bestHps = math.max(sel.projectedHps, sel.totalHps) end
		end

		-- Deallocate surplus actors immediately so RAM & L3 cache only hold optimalCores * 2.19 MiB
		if optimalCores < #readySlots then
			for idx = optimalCores + 1, #readySlots do
				local sk = readySlots[idx]
				if sk then
					st[sk] = -1
					if connByKey[sk] then
						pcall(function() connByKey[sk]:Disconnect() end)
					end
				end
			end
		end
	end

	st.activeWorkers = optimalCores
	SharedTable.increment(st, "ctrlEpoch", 1)

	return true, st, readySlots, conns, optimalCores, bestHps, sweepResults, detectedConcurrency
end

local function measureAndCalibrateBeforeHttp(kernelSource: string, kernelMod: any)
	local benchStartWall = os.clock()
	local prevProfile = loadSavedPerfProfile()
	local kernelSig = sha256Hex(kernelSource):sub(1, 16)

	-- 1) Sample baseline frame timing
	local dts: { number } = {}
	local sampleDone = false
	local sampleCo = coroutine.running()
	local sampleConn: RBXScriptConnection? = nil
	local startSampleAt = os.clock()

	sampleConn = RunService.RenderStepped:Connect(function(dt: number)
		if isActive() then table.insert(dts, math.clamp(dt, 0.001, 1.0)) end
		if (not isActive()) or #dts >= 8 or ((os.clock() - startSampleAt) >= 0.28 and #dts >= 3) then
			if sampleConn then sampleConn:Disconnect(); sampleConn = nil end
			if not sampleDone then
				sampleDone = true
				if coroutine.status(sampleCo) == "suspended" then task.spawn(sampleCo) end
			end
		end
	end)

	local timeoutThread = task.delay(0.32, function()
		if sampleConn then sampleConn:Disconnect(); sampleConn = nil end
		if not sampleDone then
			sampleDone = true
			if coroutine.status(sampleCo) == "suspended" then task.spawn(sampleCo) end
		end
	end)
	if not sampleDone then coroutine.yield() end
	pcall(task.cancel, timeoutThread)

	local medianDt, p95Dt, maxDt = 0.01667, 0.01667, 0.01667
	if #dts > 0 then
		table.sort(dts)
		medianDt = dts[math.max(1, math.floor((#dts + 1) / 2))]
		p95Dt = dts[math.max(1, math.min(#dts, math.ceil(#dts * 0.90)))]
		maxDt = dts[#dts]
	end
	local baselineFps = 1.0 / math.clamp(medianDt, 0.001, 1.0)
	local jitter = maxDt / math.max(medianDt, 0.001)
	local engineFrameSec = math.clamp(medianDt * 0.22, 0.0015, 0.0140)
	if medianDt > 0.020 then
		engineFrameSec = math.clamp(medianDt * 0.42, 0.0035, 0.0180)
	end

	baselineFpsGlobal = baselineFps
	engineFrameSecGlobal = engineFrameSec
	currentFps = baselineFps
	emaDt = medianDt
	effectiveTargetFps = computeEffectiveTargetFps(baselineFps)
	CONFIG.TargetDeadbandLowFps = math.max(CONFIG.ResumeAtFps + 1, effectiveTargetFps - 0.8)
	CONFIG.BoostAboveFps = effectiveTargetFps
	calibratedMaxSliceSec = computeCalibratedCeiling(baselineFps, engineFrameSec, effectiveTargetFps)

	local actors = collectCandidateActors()
	local availableActors = #actors

	-- Check if a valid pre-HTTP benchmark profile already exists on client JSON (zero job assigned yet)
	local cacheValid = (not CONFIG.ForceRebenchmark)
		and prevProfile ~= nil
		and prevProfile.schemaVersion == 4
		and prevProfile.deviceId == deviceId
		and type(prevProfile.vmProfile) == "table"
		and prevProfile.vmProfile.kernelSig == kernelSig
		and prevProfile.vmProfile.katPassed == true
		and type(prevProfile.singleCore) == "table"
		and (tonumber(prevProfile.singleCore.hps) or 0) > 0
		and type(prevProfile.selected) == "table"
		and (tonumber(prevProfile.selected.optimalCores) or 0) >= CONFIG.MinCores

	local kRes: any
	local recCores = 1
	local peakHps = 0
	local coreSweep: { any } = {}
	local detectedConcurrency = 1
	local hasActors = false
	local st: any = nil
	local readySlots: { string } = {}
	local actorConns: { RBXScriptConnection } = {}

	if cacheValid and prevProfile then
		local sc = prevProfile.singleCore
		local sel = prevProfile.selected
		local vp = prevProfile.vmProfile
		local savedCores = math.clamp(math.floor(tonumber(sel.optimalCores) or 1), CONFIG.MinCores, CONFIG.MaxCores)
		local savedHps = tonumber(sc.hps) or 1.0
		local stepW = tonumber(sc.exactStepWeight) or kernelMod.DEFAULT_YP_TIDE_WEIGHT
		kRes = {
			secPerShaBlock = (tonumber(sc.secPerShaUs) or 20) / 1e6,
			secPerSalsa = (tonumber(sc.secPerSalsaUs) or 8) / 1e6,
			secPerPhase3 = (tonumber(sc.secPerPhase3Us) or 150) / 1e6,
			secPerPhase4 = (tonumber(sc.secPerPhase4Us) or 150) / 1e6,
			secPerStep = (tonumber(sc.secPerStepUs) or 150) / 1e6,
			exactStepWeight = stepW,
			singleCoreHps = savedHps,
			selectedKernel = tostring(vp.selectedKernel or "looped"),
			katPassed = true,
			nativeLikely = (vp.nativeLikely == true),
			maxBatchSteps = math.clamp(tonumber(sel.maxBatchSteps) or 1024, 128, 2048),
			buffers = nil,
		}

		hasActors, st, readySlots, actorConns, recCores, peakHps, coreSweep, detectedConcurrency = bootAndSweepActors(
			kernelSource,
			actors,
			kRes.secPerStep,
			kRes.secPerSalsa,
			kRes.selectedKernel,
			kRes.exactStepWeight,
			kRes.singleCoreHps,
			kRes.maxBatchSteps,
			savedCores,
			true
		)
		if not hasActors then
			recCores = 1
			peakHps = savedHps
		else
			peakHps = math.max(tonumber(sel.measuredPeakHps) or peakHps, savedHps)
			coreSweep = (type(prevProfile.coreSweep) == "table") and prevProfile.coreSweep or {}
			detectedConcurrency = tonumber(vp.detectedConcurrency) or recCores
		end
		debugLog(string.format("Loaded saved JSON benchmark profile: %dC kernel=%s 1C=%.2fH/s peak=%.2fH/s", recCores, kRes.selectedKernel, savedHps, peakHps))
	else
		-- 2) Run Module 1 Single-Core Kernel A/B + KAT Benchmark
		local benchFn = kernelMod.benchmarkSingleCore or kernelMod.benchmarkKernels
		kRes = benchFn(RunService, CONFIG.BenchPerFrameBudgetSec, isActive, CONFIG.BenchKatBudgetSec)

		-- 3) Run Multi-Core Big-Core Sweep (2 -> 3 -> 4..6) + VSync-Immune Concurrency Probe
		hasActors, st, readySlots, actorConns, recCores, peakHps, coreSweep, detectedConcurrency = bootAndSweepActors(
			kernelSource,
			actors,
			kRes.secPerStep,
			kRes.secPerSalsa,
			kRes.selectedKernel,
			kRes.exactStepWeight,
			kRes.singleCoreHps,
			kRes.maxBatchSteps,
			nil,
			false
		)
	end

	-- 4) Use benchmark data to configure buffers, CPU slices, and RAM parameters prioritizing hash rate
	fullCoreSliceSec = math.clamp(1.0 / math.max(kRes.singleCoreHps, 0.5), CONFIG.FullCoreMinSliceSec, CONFIG.FullCoreMaxSliceSec)

	local learnedSoftMs = (prevProfile and type(prevProfile.runtimeFeedback) == "table")
		and tonumber(prevProfile.runtimeFeedback.learnedSoftCeilingMs) or nil

	local startSlice = math.clamp(calibratedMaxSliceSec * 0.58, CONFIG.MinSliceSec * 2.0, calibratedMaxSliceSec)
	if learnedSoftMs and learnedSoftMs >= 1.2 then
		startSlice = math.clamp((learnedSoftMs / 1000) * 0.88, CONFIG.MinSliceSec, calibratedMaxSliceSec)
	elseif baselineFps >= 52 and jitter < 2.2 then
		startSlice = math.clamp(calibratedMaxSliceSec * 0.65, CONFIG.MinSliceSec * 2.5, calibratedMaxSliceSec)
	elseif baselineFps < 20 then
		startSlice = CONFIG.LowFpsSliceSec
	end
	adaptiveSliceSec = startSlice
	fastWarmupUntil = os.clock() + 12.0

	local nonceChunkSize = math.clamp(math.round(math.max(16, peakHps * 2.5)), 16, 512)
	if hasActors and st then
		st.chunkSize = nonceChunkSize
		st.maxBatchSteps = kRes.maxBatchSteps
		SharedTable.increment(st, "jobEpoch", 1)
		SharedTable.increment(st, "ctrlEpoch", 1)
		kRes.buffers = nil -- Free main-thread 2.19 MiB buffer immediately when Actors own workers
	end

	local prevFeedback = (prevProfile and type(prevProfile.runtimeFeedback) == "table") and prevProfile.runtimeFeedback or {}
	local prevPeakSustained = tonumber(prevFeedback.peakSustainedHps) or 0
	local benchDurationMs = math.floor((os.clock() - benchStartWall) * 10000 + 0.5) / 10
	local allocatedRamMb = math.floor((hasActors and recCores or 1) * 2.19 * 100 + 0.5) / 100

	local profileJson = {
		schemaVersion = 4,
		deviceId = deviceId,
		deviceType = deviceType,
		updatedAt = os.time(),
		benchDurationMs = benchDurationMs,
		baseline = {
			baselineFps = math.floor(baselineFps * 10 + 0.5) / 10,
			medianDtMs = math.floor(medianDt * 10000 + 0.5) / 10,
			p95DtMs = math.floor(p95Dt * 10000 + 0.5) / 10,
			jitter = math.floor(jitter * 100 + 0.5) / 100,
			engineFrameMs = math.floor(engineFrameSec * 10000 + 0.5) / 10,
			effectiveTargetFps = effectiveTargetFps,
		},
		vmProfile = {
			kernelSig = kernelSig,
			nativeLikely = kRes.nativeLikely,
			selectedKernel = kRes.selectedKernel,
			katPassed = kRes.katPassed,
			availableActors = availableActors,
			usableActors = #readySlots,
			detectedConcurrency = detectedConcurrency,
		},
		singleCore = {
			secPerShaUs = math.floor(kRes.secPerShaBlock * 1e7 + 0.5) / 10,
			secPerSalsaUs = math.floor(kRes.secPerSalsa * 1e7 + 0.5) / 10,
			secPerPhase3Us = math.floor(kRes.secPerPhase3 * 1e7 + 0.5) / 10,
			secPerPhase4Us = math.floor(kRes.secPerPhase4 * 1e7 + 0.5) / 10,
			secPerStepUs = math.floor(kRes.secPerStep * 1e7 + 0.5) / 10,
			exactStepWeight = math.floor(kRes.exactStepWeight * 10 + 0.5) / 10,
			hps = math.floor(kRes.singleCoreHps * 1000 + 0.5) / 1000,
		},
		coreSweep = coreSweep,
		selected = {
			takeoverMode = CONFIG.TakeoverMode,
			optimalCores = hasActors and recCores or 1,
			allocatedRamMb = allocatedRamMb,
			bufferTailGuardBytes = 64,
			measuredPeakHps = math.floor(peakHps * 1000 + 0.5) / 1000,
			fullCoreSliceMs = math.floor(fullCoreSliceSec * 10000 + 0.5) / 10,
			nonceChunkSize = nonceChunkSize,
			maxBatchSteps = kRes.maxBatchSteps,
		},
		runtimeFeedback = {
			lastSustainedHps = tonumber(prevFeedback.lastSustainedHps) or 0,
			peakSustainedHps = math.max(prevPeakSustained, math.floor(peakHps * 1000 + 0.5) / 1000),
			learnedSoftCeilingMs = learnedSoftMs or 0,
			thermalDownscaleCount = tonumber(prevFeedback.thermalDownscaleCount) or 0,
		},
	}

	activePerfProfile = profileJson
	savePerfProfileJson(profileJson)

	debugLog(string.format(
		"Bench (%s): mode=%s kernel=%s kat=%s 1C=%.2fH/s best=%dC(ram=%.2fMB,conc=%d,%.2fH/s) slice=%.0fms",
		deviceType, CONFIG.TakeoverMode, kRes.selectedKernel, tostring(kRes.katPassed),
		kRes.singleCoreHps, hasActors and recCores or 1, allocatedRamMb, detectedConcurrency, peakHps,
		fullCoreSliceSec * 1000
	))

	return {
		kernelRes = kRes,
		recommendedCores = hasActors and recCores or 1,
		nonceChunkSize = nonceChunkSize,
		sharedSt = st,
		readySlots = readySlots,
		actorConns = actorConns,
	}
end

-- ============================================================================
-- 1. Network Sync Loop (Strictly WAITS Until Benchmark + JSON Save Finish)
-- ============================================================================
task.spawn(function()
	waitForBenchmarkGate()
	if not isActive() then return end
	if type(REQ_FUNC) ~= "function" then
		reportStartupOnce(false)
		return
	end

	local jobQuery = "/job?id=" .. HttpService:UrlEncode(deviceId) .. "&type=" .. HttpService:UrlEncode(deviceType)
	local quickRetryDone = false

	while isActive() do
		if not bridgeOnline then
			local _, cfgChanged = fetchRemoteConfig(lastConfigFetchAt < 0)
			if cfgChanged then
				clockOffset = 0; lastClockSyncAt = 0; pendingShares = {}
			end

			local clockOk = (lastClockSyncAt > 0 and not cfgChanged) or syncBridgeClock()
			local ok, data = false, nil
			if clockOk then
				ok, data = httpCall("GET", jobQuery, nil)
				if not ok and lastClockSyncAt > 0 and syncBridgeClock() then
					ok, data = httpCall("GET", jobQuery, nil)
				end
			end

			if ok and data then
				quickRetryDone = false
				reportStartupOnce(true)
				bridgeOnline = true
				poolOnline = (data.poolOnline == true)
				globalPaused = (data.globalPaused == true)

				local respPoolId = tostring(data.poolId or "")
				if respPoolId ~= "" and currentPoolId ~= "" and respPoolId ~= currentPoolId then pendingShares = {} end
				if respPoolId ~= "" then currentPoolId = respPoolId end

				if poolOnline and not globalPaused and type(data.job) == "table" and tostring(data.job.algo or ""):lower() == "yespowertide" then
					currentJob = data.job
					currentJobVersion = tonumber(data.job.version) or tonumber(data.jobVersion) or 0
					needLease = false; exhaustedLeaseId = -1; exhaustedSlotFlags = {}; exhaustedSlotCount = 0
				else
					currentJob = nil; currentJobVersion = 0; needLease = false
				end
				wakeMining()
			else
				reportStartupOnce(false)
				bridgeOnline = false; poolOnline = false; currentJob = nil; currentJobVersion = 0; needLease = false; liveRateHps = 0
				wakeMining()

				if not quickRetryDone then
					quickRetryDone = true
				else
					local waitGh = math.clamp(CONFIG.RetryDelaySec - (os.clock() - lastConfigFetchAt), 0.5, CONFIG.RetryDelaySec)
					waitEventWithTimeout(netWakeEvent, waitGh)
				end
			end
		else
			if (os.clock() - lastClockSyncAt) > CONFIG.ClockResyncSec then
				syncBridgeClock()
			end

			local _, _, budgetPct, stateTag = getPlayableSchedule(currentFps)
			if globalPaused then
				stateTag = "G_PAUSE"; budgetPct = 0
			elseif not poolOnline or not currentJob then
				if stateTag ~= "FPS_PAUSED" then stateTag = "WAIT_JOB"; budgetPct = 0 end
			end

			local hDelta = pendingHashes
			local hitDelta = pendingHits
			pendingHashes = 0; pendingHits = 0

			local shareToSend = (#pendingShares > 0) and table.remove(pendingShares, 1) or nil
			local jobLeaseId = currentJob and (currentJob.leaseId or 0) or -1
			local allExhausted = (jobLeaseId == exhaustedLeaseId) and (exhaustedSlotCount >= activeWorkerCores)

			local bodyPayload: { [string]: any } = {
				deviceId = deviceId,
				type = deviceType,
				fps = math.floor(currentFps * 10) / 10,
				budgetPct = budgetPct,
				state = stateTag,
				rateHps = math.floor(liveRateHps * 1000 + 0.5) / 1000,
				hashesDelta = hDelta,
				hitsDelta = hitDelta,
				jobVersion = currentJobVersion,
				hasJob = (currentJob ~= nil) and (not allExhausted),
				needLease = needLease,
			}
			if shareToSend ~= nil then bodyPayload.share = shareToSend end

			local ok, data = httpCall("POST", "/submit", bodyPayload)
			if not ok or not data then
				pendingHashes = pendingHashes + hDelta
				pendingHits = pendingHits + hitDelta
				if shareToSend ~= nil and #pendingShares < 16 then table.insert(pendingShares, 1, shareToSend) end
				bridgeOnline = false; poolOnline = false; currentJob = nil; currentJobVersion = 0; liveRateHps = 0; quickRetryDone = false
				wakeMining()
			else
				poolOnline = (data.poolOnline == true)
				globalPaused = (data.globalPaused == true)
				local respPoolId = tostring(data.poolId or "")
				if respPoolId ~= "" and currentPoolId ~= "" and respPoolId ~= currentPoolId then
					currentJob = nil; currentJobVersion = 0; exhaustedLeaseId = -1; exhaustedSlotFlags = {}; exhaustedSlotCount = 0; pendingShares = {}
				end
				if respPoolId ~= "" then currentPoolId = respPoolId end

				if globalPaused or not poolOnline then
					currentJob = nil; currentJobVersion = 0; needLease = false
				elseif type(data.job) == "table" then
					if tostring(data.job.algo or ""):lower() == "yespowertide" then
						local incomingLid = tonumber(data.job.leaseId) or 0
						local incomingVer = tonumber(data.job.version) or tonumber(data.jobVersion) or currentJobVersion
						local incomingBlob = tostring(data.job.blob or "")
						local prevLid = currentJob and (currentJob.leaseId or 0) or -1
						local prevBlob = currentJob and tostring(currentJob.blob or "") or ""
						if incomingLid ~= prevLid or incomingVer ~= currentJobVersion or incomingBlob ~= prevBlob then
							currentJob = data.job
							currentJobVersion = incomingVer
							needLease = false; exhaustedLeaseId = -1; exhaustedSlotFlags = {}; exhaustedSlotCount = 0
						end
					else
						currentJob = nil; currentJobVersion = 0; needLease = false
					end
				end

				wakeMining()

				if (#pendingShares > 0 or needLease) and poolOnline and not globalPaused then
					-- Zero-wait drain for shares and lease prefetch
				elseif not currentJob and poolOnline and not globalPaused then
					waitEventWithTimeout(netWakeEvent, math.min(1.0, CONFIG.HeartbeatSec))
				else
					waitEventWithTimeout(netWakeEvent, CONFIG.HeartbeatSec)
				end
			end
		end
	end
end)

-- ============================================================================
-- 2. Main Calibration & Mining Orchestrator
-- ============================================================================
task.spawn(function()
	applyDeltaHardwareTuning()

	local kernelSource, kernelMod = loadKernelModuleSource()
	if not isActive() or not kernelSource or not kernelMod then
		releaseBenchmarkGate()
		reportStartupOnce(false)
		return
	end

	-- Strict rule: Benchmark BEFORE HTTP GET /job (only when no job assigned yet)
	local profile = measureAndCalibrateBeforeHttp(kernelSource, kernelMod)
	if not isActive() then
		releaseBenchmarkGate()
		return
	end

	local kRes = profile.kernelRes
	local stepWeight = (kRes.exactStepWeight > 0) and kRes.exactStepWeight or kernelMod.DEFAULT_YP_TIDE_WEIGHT
	local st = profile.sharedSt
	local hasActors = (st ~= nil and #profile.readySlots > 0)

	if hasActors and st then
		bootedWorkerCores = profile.recommendedCores
		activeWorkerCores = profile.recommendedCores
		sharedState = st
		parallelMode = true
		if getgenv then
			local conns = profile.actorConns
			getgenv().SILENT_BRIDGE_STOP_ACTORS = function()
				pcall(function() st.active = 0; st.runId = -1 end)
				for _, c in ipairs(conns) do pcall(function() c:Disconnect() end) end
			end
		end
	else
		bootedWorkerCores = 1; activeWorkerCores = 1; parallelMode = false
	end

	releaseBenchmarkGate()

	local lastProfilePersistAt = os.clock()
	local function maybePersistRuntimeFeedback(now: number)
		if activePerfProfile and (now - lastProfilePersistAt) >= 45.0 then
			lastProfilePersistAt = now
			local rf = activePerfProfile.runtimeFeedback
			if type(rf) == "table" then
				local roundedLive = math.floor(liveRateHps * 1000 + 0.5) / 1000
				rf.lastSustainedHps = roundedLive
				rf.peakSustainedHps = math.max(tonumber(rf.peakSustainedHps) or 0, roundedLive)
				rf.learnedSoftCeilingMs = math.floor((softCeilingSlice or adaptiveSliceSec) * 10000 + 0.5) / 10
				rf.thermalDownscaleCount = thermalDownscaleCount
				activePerfProfile.updatedAt = os.time()
				savePerfProfileJson(activePerfProfile)
			end
		end
	end

	if hasActors and st then
		local lastPollAt = os.clock()
		local lastSlotH = table.create(6, 0)
		local lastSlotS = table.create(6, 0)
		local lastHits = 0
		local pushedJobVer = -1
		local pushedLeaseId = -1
		local pushedBlob = ""
		local lastPushedActive = -1
		local lastPushedWorkers = -1
		local lastPushedSlice = -1
		local lastPushedSkip = -1

		while isActive() do
			local sliceBudgetSec, frameSkip = getPlayableSchedule(currentFps)
			local jobLeaseId = currentJob and (currentJob.leaseId or 0) or -1
			local allExhausted = (jobLeaseId == exhaustedLeaseId) and (exhaustedSlotCount >= activeWorkerCores)
			local canRun = bridgeOnline and poolOnline and (not globalPaused) and (sliceBudgetSec > 0) and (currentJob ~= nil) and (not allExhausted)

			local ctrlChanged = false
			local jobChanged = false
			if canRun and currentJob then
				isMiningActive = true
				local jobBlob = tostring(currentJob.blob or "")
				if currentJob.version ~= pushedJobVer or jobLeaseId ~= pushedLeaseId or jobBlob ~= pushedBlob then
					local nStart = tonumber(currentJob.nonceStart) or 0
					local nEnd = tonumber(currentJob.nonceEnd) or (nStart + 5000000)
					st.jobVer = tonumber(currentJob.version) or 0
					st.leaseId = jobLeaseId
					st.cleanJobs = (currentJob.cleanJobs ~= false) and 1 or 0
					st.nextNonce = nStart
					st.nonceEnd = nEnd
					st.chunkSize = profile.nonceChunkSize
					st.jobId = tostring(currentJob.jobId or "")
					st.blob = jobBlob
					st.target = tostring(currentJob.target or "")
					pushedJobVer = currentJob.version; pushedLeaseId = jobLeaseId; pushedBlob = jobBlob
					jobChanged = true
				end
				if lastPushedActive ~= 1 or lastPushedWorkers ~= activeWorkerCores or lastPushedSlice ~= sliceBudgetSec or lastPushedSkip ~= frameSkip then
					st.activeWorkers = activeWorkerCores; st.active = 1; st.sliceBudgetSec = sliceBudgetSec; st.frameSkip = frameSkip
					lastPushedActive = 1; lastPushedWorkers = activeWorkerCores; lastPushedSlice = sliceBudgetSec; lastPushedSkip = frameSkip
					ctrlChanged = true
				end
			else
				isMiningActive = false
				if lastPushedActive ~= 0 or lastPushedSlice ~= 0 then
					st.active = 0; st.sliceBudgetSec = 0; lastPushedActive = 0; lastPushedSlice = 0
					ctrlChanged = true
				end
				if isPausedByFps or not bridgeOnline or not poolOnline or globalPaused then liveRateHps = 0 end
			end

			if jobChanged then SharedTable.increment(st, "jobEpoch", 1) end
			if ctrlChanged then SharedTable.increment(st, "ctrlEpoch", 1) end

			local now = os.clock()
			local dtPoll = now - lastPollAt
			if dtPoll >= 0.24 then
				local dHashes, dSteps = 0, 0
				for k = 1, bootedWorkerCores do
					local ks = tostring(k)
					local ch = tonumber(st["h_" .. ks]) or 0
					local cs10 = tonumber(st["s_" .. ks]) or 0
					if ch > lastSlotH[k] then dHashes = dHashes + (ch - lastSlotH[k]); lastSlotH[k] = ch end
					if cs10 > lastSlotS[k] then dSteps = dSteps + ((cs10 - lastSlotS[k]) / 10); lastSlotS[k] = cs10 end
				end
				local curHits = tonumber(st.hits) or 0
				local dHits = math.max(0, curHits - lastHits)
				lastHits = curHits; lastPollAt = now

				pendingHashes = pendingHashes + dHashes
				pendingHits = pendingHits + dHits
				if dSteps > 0 then
					local instRate = (dSteps / stepWeight) / dtPoll
					liveRateHps = (liveRateHps <= 0) and instRate or ((liveRateHps * 0.78) + (instRate * 0.22))
				end
				maybePersistRuntimeFeedback(now)
			end

			waitEventWithTimeout(mineWakeEvent, 0.25)
		end

		st.active = 0; st.runId = -1
		SharedTable.increment(st, "ctrlEpoch", 1)
		return
	end

	-- Single-Core Native Engine Fallback (Full 1-Core Takeover)
	local engine = kernelMod.createEngine(
		function(jobId: string, nonceHex: string, resultHex: string)
			pendingHits = pendingHits + 1
			if jobId ~= "" and #pendingShares < 16 then
				table.insert(pendingShares, { jobId = jobId, nonce = nonceHex, result = resultHex })
				wakeNetwork()
			end
		end,
		kRes.buffers,
		kRes.secPerStep,
		kRes.secPerSalsa,
		(kRes.selectedKernel == "unrolled"),
		kRes.maxBatchSteps,
		false
	)

	local activeJobVer, activeLeaseId, activeBlob = -1, -1, ""
	local nonce, nonceEnd = 0, 0
	local lastCycleEndAt = os.clock()

	local function checkStopOnBoundary(): boolean
		if not currentJob or needLease then return true end
		local lid = currentJob.leaseId or 0
		return (currentJob.version ~= activeJobVer) or (lid ~= activeLeaseId) or (tostring(currentJob.blob or "") ~= activeBlob)
	end

	while isActive() do
		local sliceBudgetSec, frameSkip = getPlayableSchedule(currentFps)
		local jobLeaseId = currentJob and (currentJob.leaseId or 0) or -1
		if not bridgeOnline or not poolOnline or globalPaused or sliceBudgetSec <= 0 or not currentJob or needLease or jobLeaseId == exhaustedLeaseId then
			if not bridgeOnline or not poolOnline or not currentJob then engine.resetPhase() end
			isMiningActive = false
			if isPausedByFps or not bridgeOnline or not poolOnline or globalPaused then liveRateHps = 0 end
			lastCycleEndAt = os.clock()
			waitEventWithTimeout(mineWakeEvent, 0.25)
		else
			isMiningActive = true
			local jobBlob = tostring(currentJob.blob or "")
			local wantsSwitch = (currentJob.version ~= activeJobVer) or (jobLeaseId ~= activeLeaseId) or (jobBlob ~= activeBlob)
			if wantsSwitch then
				local jobClean = (currentJob.cleanJobs ~= false)
				local canDefer = (engine.getPhase() > 0) and (not jobClean) and (jobLeaseId ~= exhaustedLeaseId)
				if not canDefer then
					if currentJob.version ~= activeJobVer or jobBlob ~= activeBlob then
						engine.prepareJob(tostring(currentJob.jobId or ""), jobBlob, tostring(currentJob.target or ""))
						activeBlob = jobBlob
					end
					activeJobVer = currentJob.version; activeLeaseId = jobLeaseId
					nonce = tonumber(currentJob.nonceStart) or 0
					nonceEnd = tonumber(currentJob.nonceEnd) or (nonce + 5000000)
					engine.resetPhase()
				end
			end

			local nextNonce, sliceCount, sliceSteps, exhausted = engine.runSlice(
				sliceBudgetSec, nonce, nonceEnd, 1, checkStopOnBoundary, isActive
			)
			nonce = nextNonce
			if exhausted then
				exhaustedLeaseId = activeLeaseId; exhaustedSlotCount = 1; needLease = true; wakeNetwork()
			end

			local nowEnd = os.clock()
			local cycleWall = math.max(nowEnd - lastCycleEndAt, 0.001)
			lastCycleEndAt = nowEnd
			pendingHashes = pendingHashes + sliceCount
			if sliceSteps > 0 then
				local instRate = (sliceSteps / stepWeight) / cycleWall
				liveRateHps = (liveRateHps <= 0) and instRate or ((liveRateHps * 0.78) + (instRate * 0.22))
			end
			maybePersistRuntimeFeedback(nowEnd)

			for _ = 0, frameSkip do
				if not isActive() then break end
				RunService.Heartbeat:Wait()
			end
		end
	end
end)

-- === END OF BridgeClient.luau ===
