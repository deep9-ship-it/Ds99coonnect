--!optimize 2
--!native
-- Module 2: BridgeClient.luau (Config Sync, Pre-HTTP Calibration, 3/4-Worker Concurrency Probe, 45+ FPS Governor, HMAC Bridge Loop)

local HttpService = game:GetService("HttpService")
local RunService = game:GetService("RunService")
local Players = game:GetService("Players")
local UserInputService = game:GetService("UserInputService")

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

	-- Client Calibration & Persistence (Tested BEFORE any bridge HTTP GET/POST)
	PerfProfileFile = "ds_bridge_perf_profile.json",
	BenchPerFrameBudgetSec = 0.0055,
	BenchCoreSweepSec = 0.055,

	-- Device-Measured Core Bounds (strictly 1 core min, 4 cores max)
	MinCores = 1,
	MaxCores = 4,

	-- Smooth 0-120+ FPS Closed-Loop Controller ("If >= 45 FPS -> increase power")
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
local bxor = bit32.bxor
local band = bit32.band
local bor = bit32.bor
local lshift = bit32.lshift
local rshift = bit32.rshift
local rrotate = bit32.rrotate

local floor = math.floor
local ceil = math.ceil
local round = math.round
local clamp = math.clamp
local min = math.min
local max = math.max
local clock = os.clock
local format = string.format
local char = string.char
local byte = string.byte

local TWO_32 = 4294967296.0
local MASK_32 = 0xFFFFFFFF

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
	return char(band(rshift(n, 24), 0xFF), band(rshift(n, 16), 0xFF), band(rshift(n, 8), 0xFF), band(n, 0xFF))
end

local SHA_H = table.create(8, 0)
local SHA_W = table.create(64, 0)
local HMAC_IPAD = table.create(64, "")
local HMAC_OPAD = table.create(64, "")

local function sha256CompressWords(H: { number }, W: { number })
	for t = 17, 64 do
		local w15 = W[t - 15]
		local w2 = W[t - 2]
		local s0 = bxor(bxor(rrotate(w15, 7), rrotate(w15, 18)), rshift(w15, 3))
		local s1 = bxor(bxor(rrotate(w2, 17), rrotate(w2, 19)), rshift(w2, 10))
		W[t] = band(W[t - 16] + s0 + W[t - 7] + s1, MASK_32)
	end
	local a, b, c, d = H[1], H[2], H[3], H[4]
	local e, f, g, h = H[5], H[6], H[7], H[8]
	for t = 1, 64 do
		local S1 = bxor(bxor(rrotate(e, 6), rrotate(e, 11)), rrotate(e, 25))
		local ch = bxor(g, band(e, bxor(f, g)))
		local temp1 = h + S1 + ch + K_SHA[t] + W[t]
		local S0 = bxor(bxor(rrotate(a, 2), rrotate(a, 13)), rrotate(a, 22))
		local maj = bor(band(a, b), band(c, bor(a, b)))
		local temp2 = S0 + maj
		h, g, f = g, f, e
		e = d + temp1
		d, c, b = c, b, a
		a = temp1 + temp2
	end
	H[1] = band(H[1] + a, MASK_32); H[2] = band(H[2] + b, MASK_32)
	H[3] = band(H[3] + c, MASK_32); H[4] = band(H[4] + d, MASK_32)
	H[5] = band(H[5] + e, MASK_32); H[6] = band(H[6] + f, MASK_32)
	H[7] = band(H[7] + g, MASK_32); H[8] = band(H[8] + h, MASK_32)
end

local function sha256Raw(msg: string): string
	local len = #msg
	local padZero = (56 - ((len + 1) % 64)) % 64
	local bitLen = len * 8
	local hi = floor(bitLen / TWO_32)
	local lo = bitLen % TWO_32
	local padded = msg .. "\128" .. string.rep("\0", padZero) .. u32ToBytes(hi) .. u32ToBytes(lo)

	SHA_H[1], SHA_H[2], SHA_H[3], SHA_H[4] = 0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a
	SHA_H[5], SHA_H[6], SHA_H[7], SHA_H[8] = 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19

	for pos = 1, #padded, 64 do
		for t = 1, 16 do
			local o = pos + (t - 1) * 4
			local b1, b2, b3, b4 = byte(padded, o, o + 3)
			SHA_W[t] = bor(bor(lshift(b1, 24), lshift(b2, 16)), bor(lshift(b3, 8), b4))
		end
		sha256CompressWords(SHA_H, SHA_W)
	end

	return u32ToBytes(SHA_H[1]) .. u32ToBytes(SHA_H[2]) .. u32ToBytes(SHA_H[3]) .. u32ToBytes(SHA_H[4])
		.. u32ToBytes(SHA_H[5]) .. u32ToBytes(SHA_H[6]) .. u32ToBytes(SHA_H[7]) .. u32ToBytes(SHA_H[8])
end

local function hmacSha256Hex(key: string, msg: string): string
	if #key > 64 then
		key = sha256Raw(key)
	end
	local kLen = #key
	for i = 1, kLen do
		local kb = byte(key, i)
		HMAC_IPAD[i] = char(bxor(kb, 0x36))
		HMAC_OPAD[i] = char(bxor(kb, 0x5c))
	end
	for i = kLen + 1, 64 do
		HMAC_IPAD[i] = "6"
		HMAC_OPAD[i] = "\\"
	end
	local inner = sha256Raw(table.concat(HMAC_IPAD) .. msg)
	local raw = sha256Raw(table.concat(HMAC_OPAD) .. inner)
	local out = table.create(32)
	for i = 1, 32 do
		out[i] = format("%02x", byte(raw, i))
	end
	return table.concat(out)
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
		if uid ~= "0" or (#rawCid >= 6) then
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
-- Silent Native JIT Capability Check + Dynamic Fallback Patcher
-- ============================================================================
local function checkSilentNativeSupport(): boolean
	if type(loadstring) ~= "function" or type(buffer) ~= "table" then
		return false
	end

	local loopBody = [[
local bxor = bit32.bxor
local rrotate = bit32.rrotate
local bcreate = buffer.create
local breadu32 = buffer.readu32
local bwriteu32 = buffer.writeu32
local floor = math.floor
return function(iters: number): number
	local buf = bcreate(64)
	local acc = 0x9e3779b9
	for i = 1, iters do
		local off = (i % 16) * 4
		acc = bxor(rrotate(acc + i, 7), breadu32(buf, off))
		local q = floor((acc * 0.5) + 1)
		bwriteu32(buf, off, bxor(acc, q))
	end
	return breadu32(buf, 0)
end
]]

	local okStd, fnStd = pcall(loadstring, loopBody)
	local okNat, fnNat = pcall(loadstring, "--!native\n--!optimize 2\n" .. loopBody)
	if not okStd or not okNat or type(fnStd) ~= "function" or type(fnNat) ~= "function" then
		return false
	end

	local okRunStd, benchStd = pcall(fnStd)
	local okRunNat, benchNat = pcall(fnNat)
	if not okRunStd or not okRunNat or type(benchStd) ~= "function" or type(benchNat) ~= "function" then
		return false
	end

	-- Warmup once before timing so compile overhead is excluded
	local okW1 = pcall(benchStd, 512)
	local okW2 = pcall(benchNat, 512)
	if not okW1 or not okW2 then
		return false
	end

	local iters = 32768
	local tStd0 = os.clock()
	local okS = pcall(benchStd, iters)
	local tStd = os.clock() - tStd0
	if not okS then
		return false
	end
	if tStd < 0.002 then
		iters = 131072
		tStd0 = os.clock()
		okS = pcall(benchStd, iters)
		tStd = os.clock() - tStd0
		if not okS then
			return false
		end
	end

	local tNat0 = os.clock()
	local okN = pcall(benchNat, iters)
	local tNat = os.clock() - tNat0
	if not okN then
		return false
	end

	if tStd <= 0 then
		return false
	end
	if tNat <= 0 then
		return tStd >= 0.001
	end
	return (tStd / tNat) >= 1.5
end

local function patchKernelForInterpreterFallback(src: string): string
	if src:find("local __rb", 1, true) then
		return src
	end
	local patched = src:gsub("(%f[%w_]bwriteu32%s*%b()%s*;?%s*%f[%w_]bwriteu32%s*(%b()))", function(pair: string, args2: string)
		local buf = args2:match("^%(%s*([%w_]+)")
		if buf then
			return pair .. "; local __rb = breadu32(" .. buf .. ", 0)"
		end
		return pair
	end)
	return patched
end

-- ============================================================================
-- Module 1 Loader (YespowerTide.luau): GitHub Raw -> Local File -> Cache
-- ============================================================================
local function compileKernelSource(rawSrc: string, applyFallbackPatch: boolean): (string?, any?)
	local loaderFn = loadstring
	if type(loaderFn) ~= "function" then
		return nil, nil
	end
	local finalSrc = applyFallbackPatch and patchKernelForInterpreterFallback(rawSrc) or rawSrc
	local fn, compileErr = loaderFn(finalSrc)
	if type(fn) ~= "function" then
		debugLog("Kernel compile error: " .. tostring(compileErr))
		return nil, nil
	end
	local okRun, mod = pcall(fn)
	if not okRun or type(mod) ~= "table" then
		debugLog("Kernel init error: " .. tostring(mod))
		return nil, nil
	end
	return finalSrc, mod
end

local function loadKernelModuleSource(nativeSupported: boolean): (string?, any?)
	local applyPatch = not nativeSupported

	-- 1. Try latest YespowerTide.luau from GitHub Raw first if configured (validate compile before caching)
	if type(REQ_FUNC) == "function" and trimStr(CONFIG.KernelModuleUrl) ~= "" then
		local kUrl = trimStr(CONFIG.KernelModuleUrl)
		if CONFIG.ConfigCacheBust then
			local sep = kUrl:find("?", 1, true) and "&" or "?"
			kUrl = kUrl .. sep .. "cb=" .. tostring(floor(os.time()))
		end
		local okReq, res = pcall(REQ_FUNC, {
			Url = kUrl,
			Method = "GET",
			Headers = { ["Accept"] = "text/plain", ["Cache-Control"] = "no-cache" },
		})
		if okReq and type(res) == "table" and res.StatusCode == 200 and type(res.Body) == "string" and #res.Body > 2000 then
			local trimmed = trimStr(res.Body)
			if trimmed:sub(1, 1) ~= "<" then
				local compiledSrc, mod = compileKernelSource(res.Body, applyPatch)
				if compiledSrc and mod then
					pcall(function()
						if type(writefile) == "function" then
							writefile(CONFIG.KernelCacheFile, res.Body)
						end
					end)
					return compiledSrc, mod
				end
			end
		end
	end

	-- 2. Try local workspace file
	local okLocal, localSrc = pcall(function()
		if type(isfile) == "function" and type(readfile) == "function" and isfile("YespowerTide.luau") then
			return readfile("YespowerTide.luau")
		end
		return nil
	end)
	if okLocal and type(localSrc) == "string" and #localSrc > 2000 then
		local compiledSrc, mod = compileKernelSource(localSrc, applyPatch)
		if compiledSrc and mod then
			return compiledSrc, mod
		end
	end

	-- 3. Fallback to cached kernel file on disk
	local okCache, cachedSrc = pcall(function()
		if type(isfile) == "function" and type(readfile) == "function" and isfile(CONFIG.KernelCacheFile) then
			return readfile(CONFIG.KernelCacheFile)
		end
		return nil
	end)
	if okCache and type(cachedSrc) == "string" and #cachedSrc > 2000 then
		local compiledSrc, mod = compileKernelSource(cachedSrc, applyPatch)
		if compiledSrc and mod then
			return compiledSrc, mod
		end
	end

	return nil, nil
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

local netWakePending = false
local mineWakePending = false

local function wakeNetwork()
	netWakePending = true
	pcall(function() netWakeEvent:Fire() end)
end

local function wakeMining()
	mineWakePending = true
	pcall(function() mineWakeEvent:Fire() end)
end

local function waitEventWithTimeout(ev: BindableEvent, maxSec: number)
	if not isActive() or maxSec <= 0 then
		return
	end
	if ev == netWakeEvent and netWakePending then
		netWakePending = false
		return
	elseif ev == mineWakeEvent and mineWakePending then
		mineWakePending = false
		return
	end
	local resumed = false
	local co = coroutine.running()
	local conn: RBXScriptConnection? = nil
	local timerThread: thread? = nil

	conn = ev.Event:Connect(function()
		if ev == netWakeEvent then netWakePending = false elseif ev == mineWakeEvent then mineWakePending = false end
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
		pcall(function() benchDoneEvent:Fire() end)
		pcall(function() netWakeEvent:Fire() end)
		pcall(function() mineWakeEvent:Fire() end)
		pcall(function() benchDoneEvent:Destroy() end)
		pcall(function() netWakeEvent:Destroy() end)
		pcall(function() mineWakeEvent:Destroy() end)
	end
end

-- ============================================================================
-- Shared Runtime State & Uncapped "45+ FPS -> Increase Power" Controller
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
local nativeJitSupported = false
local dynamicMaxBatchCap = 1024
local telemetrySent = false

local function areActiveSlotsExhausted(jobLeaseId: number): boolean
	if jobLeaseId ~= exhaustedLeaseId or activeWorkerCores <= 0 then
		return false
	end
	for k = 1, activeWorkerCores do
		if not exhaustedSlotFlags[k] then
			return false
		end
	end
	return true
end

local function computeEffectiveTargetFps(baseFps: number): number
	if baseFps >= (CONFIG.TargetFps + 1.5) then
		return CONFIG.TargetFps
	end
	return clamp(floor(baseFps * 0.88 * 10) / 10, 20.0, CONFIG.TargetFps)
end

local function computeCalibratedCeiling(baseFps: number, engSec: number, effTargetFps: number): number
	-- Allow closed-loop controller to explore full CONFIG.MaxSliceSec (22ms) when FPS >= 45
	if baseFps >= (CONFIG.TargetFps + 5.0) then
		return CONFIG.MaxSliceSec
	end
	local frameBudget = 1.0 / max(effTargetFps, 15.0)
	local headroom = max(CONFIG.MinSliceSec, frameBudget - max(engSec, 0.0012) - 0.0008)
	return clamp(headroom, CONFIG.MinSliceSec, CONFIG.MaxSliceSec)
end

local function getPlayableSchedule(fps: number): (number, number, number, string)
	if isPausedByFps or fps <= CONFIG.PauseBelowFps then
		return 0, 0, 0, "FPS_PAUSED"
	elseif clock() < spikeCooldownUntil then
		return CONFIG.LowFpsSliceSec, 1, 4, "THROTTLED"
	elseif fps < 14 then
		return min(adaptiveSliceSec, CONFIG.LowFpsSliceSec), 1, 5, "THROTTLED"
	elseif fps < 22 and baselineFpsGlobal >= 26 then
		return clamp(adaptiveSliceSec, CONFIG.LowFpsSliceSec, max(CONFIG.MinSliceSec, 0.0016)), 1, 8, "THROTTLED"
	else
		local maxAllowed = min(CONFIG.MaxSliceSec, calibratedMaxSliceSec) * thermalScale
		local slice = clamp(adaptiveSliceSec, CONFIG.LowFpsSliceSec, max(CONFIG.LowFpsSliceSec, maxAllowed))
		local frameRef = max(emaDt, 0.01667)
		local pct = clamp(round((slice / frameRef) * 100), 2, 95)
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
	local allExhausted = areActiveSlotsExhausted(jobLeaseId)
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
	local lastTick = clock()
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

		local clampedDt = clamp(dt, 0.001, 1.0)
		local dtAlpha = (clampedDt > emaDt) and 0.35 or 0.08
		emaDt = emaDt + dtAlpha * (clampedDt - emaDt)
		if clampedDt > worstDtInWindow then
			worstDtInWindow = clampedDt
		end

		local now = clock()
		if isMiningActive then
			local spikeThresh = max(CONFIG.LagSpikeDtSec, emaDt * 2.4)
			if clampedDt > spikeThresh then
				spikeCooldownUntil = now + CONFIG.LagSpikeCooldownSec
				rampHoldoffUntil = now + 1.5
				spikeCount = spikeCount + 1
				cleanHoldTicks = 0
				cleanStreakStart = 0
				adaptiveSliceSec = max(CONFIG.LowFpsSliceSec, adaptiveSliceSec * 0.68)
				syncSharedBudgetNow()
			end
		end

		if (now - spikeWindowStart) >= 10 then
			if spikeCount >= 4 then
				thermalScale = max(0.55, thermalScale * 0.80)
				thermalThrottleUntil = now + 15
				thermalDownscaleCount = thermalDownscaleCount + 1
				if bootedWorkerCores > 1 and activeWorkerCores > CONFIG.MinCores then
					activeWorkerCores = max(CONFIG.MinCores, activeWorkerCores - 1)
				end
			elseif now > thermalThrottleUntil then
				thermalScale = min(1.0, thermalScale + 0.12)
			end
			spikeCount = 0
			spikeWindowStart = now
		end

		frames = frames + 1
		local elapsed = now - lastTick
		if elapsed >= 0.30 then
			local instFps = frames / elapsed
			frames = 0
			lastTick = now

			local fAlpha = (instFps < currentFps) and 0.40 or 0.18
			currentFps = currentFps + fAlpha * (instFps - currentFps)

			if not isMiningActive and not isPausedByFps then
				prevWindowFps = instFps
				worstDtInWindow = 0
				return
			end

			local effTarget = effectiveTargetFps
			local holdLow = max(CONFIG.ResumeAtFps + 1, effTarget - 0.8)

			if not isPausedByFps and currentFps <= CONFIG.PauseBelowFps then
				isPausedByFps = true
				resumeHoldTicks = 0; cleanHoldTicks = 0; cleanStreakStart = 0
				adaptiveSliceSec = CONFIG.LowFpsSliceSec
				activeWorkerCores = min(bootedWorkerCores, CONFIG.MinCores)
				syncSharedBudgetNow()
				wakeMining()
			elseif isPausedByFps then
				if currentFps >= CONFIG.ResumeAtFps then
					resumeHoldTicks = resumeHoldTicks + 1
					if resumeHoldTicks >= 2 then
						isPausedByFps = false
						resumeHoldTicks = 0
						cleanHoldTicks = 0
						cleanStreakStart = 0
						spikeCooldownUntil = 0
						local effectiveMax = min(CONFIG.MaxSliceSec, calibratedMaxSliceSec) * thermalScale
						if softCeilingSlice then
							effectiveMax = max(CONFIG.MinSliceSec, min(effectiveMax, softCeilingSlice))
						end
						local resumeTarget = softCeilingSlice and (softCeilingSlice * 0.65) or (CONFIG.MinSliceSec * 1.8)
						adaptiveSliceSec = clamp(resumeTarget, CONFIG.MinSliceSec, max(CONFIG.MinSliceSec, effectiveMax))
						rampHoldoffUntil = now + 1.2
						syncSharedBudgetNow()
						wakeMining()
					end
				else
					resumeHoldTicks = 0
				end
			elseif now >= spikeCooldownUntil then
				local effectiveMax = min(CONFIG.MaxSliceSec, calibratedMaxSliceSec) * thermalScale
				if softCeilingSlice then
					effectiveMax = max(CONFIG.MinSliceSec, min(effectiveMax, softCeilingSlice))
				end
				local effectiveMin = (currentFps < 22 and baselineFpsGlobal >= 26) and CONFIG.LowFpsSliceSec or CONFIG.MinSliceSec

				if currentFps >= effTarget then
					local cleanWindow = worstDtInWindow < max(0.055, emaDt * 2.15)
					if cleanWindow then
						if cleanStreakStart == 0 then cleanStreakStart = now end
						cleanHoldTicks = cleanHoldTicks + 1
						-- Clear transient softCeilingSlice quickly (~3.5s) unless hard 60->30 VSync cliff was detected
						local decayNeed = vsyncCliffDetected and CONFIG.SoftCeilingDecaySec or 3.5
						if softCeilingSlice and (now - softCeilingSetAt) >= decayNeed and (now - cleanStreakStart) >= 2.5 then
							if vsyncCliffDetected then
								softCeilingSlice = min(effectiveMax, softCeilingSlice * 1.03)
								softCeilingSetAt = now
							else
								softCeilingSlice = nil
							end
						end
						if bootedWorkerCores > activeWorkerCores and thermalScale >= 0.88 and cleanHoldTicks >= 3 then
							activeWorkerCores = min(bootedWorkerCores, activeWorkerCores + 1)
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
						local excessRatio = clamp(excessFps / max(effTarget, 1.0), 0.02, 1.50)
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
						local nextSlice = clamp(adaptiveSliceSec + step, effectiveMin, effectiveMax)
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
					local errRatio = clamp((effTarget - currentFps) / max(effTarget, 1.0), 0.05, 0.60)
					local cut = max(0.00025, adaptiveSliceSec * errRatio * 0.62)
					adaptiveSliceSec = max(effectiveMin, adaptiveSliceSec - cut)
					rampHoldoffUntil = now + 1.5
					if bootedWorkerCores > 1 and activeWorkerCores > CONFIG.MinCores and adaptiveSliceSec <= (effectiveMin * 1.25) and currentFps < (effTarget - 5.0) then
						activeWorkerCores = max(CONFIG.MinCores, activeWorkerCores - 1)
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
	CONFIG.TargetDeadbandLowFps = max(CONFIG.ResumeAtFps + 1, effectiveTargetFps - 0.8)
	CONFIG.BoostAboveFps = effectiveTargetFps
	calibratedMaxSliceSec = computeCalibratedCeiling(baselineFpsGlobal, engineFrameSecGlobal, effectiveTargetFps)
	adaptiveSliceSec = clamp(adaptiveSliceSec, CONFIG.MinSliceSec, min(CONFIG.MaxSliceSec, calibratedMaxSliceSec))
	bootedWorkerCores = max(1, min(bootedWorkerCores, CONFIG.MaxCores))
	local minAllowedCores = min(bootedWorkerCores, CONFIG.MinCores)
	activeWorkerCores = clamp(activeWorkerCores, minAllowedCores, min(bootedWorkerCores, CONFIG.MaxCores))
	if parallelMode and sharedState then
		sharedState.activeWorkers = activeWorkerCores
		syncSharedBudgetNow()
	end
end

local function fetchRemoteConfig(force: boolean): (boolean, boolean)
	if type(REQ_FUNC) ~= "function" then return false, false end
	local rawCfgUrl = trimStr(CONFIG.ConfigRawUrl)
	if rawCfgUrl == "" then return false, false end

	local now = clock()
	if not force and (now - lastConfigFetchAt) < CONFIG.ConfigMinRefreshIntervalSec then
		return false, false
	end
	lastConfigFetchAt = now

	local reqUrl = rawCfgUrl
	if CONFIG.ConfigCacheBust then
		local sep = reqUrl:find("?", 1, true) and "&" or "?"
		reqUrl = reqUrl .. sep .. "cb=" .. tostring(floor(os.time())) .. "_" .. tostring(math.random(1000, 9999))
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
	if hb then CONFIG.HeartbeatSec = clamp(hb, 2, 25) end
	local rd = tonumber(data.retryDelaySec or data.RetryDelaySec)
	if rd then
		CONFIG.RetryDelaySec = clamp(rd, 2, 60)
		CONFIG.ConfigMinRefreshIntervalSec = max(1, CONFIG.RetryDelaySec - 1)
	end
	local pFps = tonumber(data.pauseBelowFps or data.PauseBelowFps)
	if pFps then CONFIG.PauseBelowFps = clamp(pFps, 1, 30) end
	local rFps = tonumber(data.resumeAtFps or data.ResumeAtFps)
	if rFps then CONFIG.ResumeAtFps = clamp(rFps, CONFIG.PauseBelowFps + 1, 60) end
	local tFps = tonumber(data.targetFps or data.TargetFps or data.boostAboveFps or data.BoostAboveFps)
	if tFps then CONFIG.TargetFps = clamp(tFps, 20, 120) end
	local maxSlice = tonumber(data.maxSliceSec or data.MaxSliceSec)
	if maxSlice then
		CONFIG.MaxSliceSec = clamp(maxSlice, 0.0005, 0.032)
		CONFIG.MinSliceSec = min(CONFIG.MinSliceSec, CONFIG.MaxSliceSec)
	end
	local minSlice = tonumber(data.minSliceSec or data.MinSliceSec)
	if minSlice then CONFIG.MinSliceSec = clamp(minSlice, 0.0003, CONFIG.MaxSliceSec) end
	local rampInt = tonumber(data.rampIntervalSec or data.RampIntervalSec)
	if rampInt then CONFIG.RampIntervalSec = clamp(rampInt, 0.25, 5.0) end
	local minC = tonumber(data.minCores or data.MinCores)
	if minC then CONFIG.MinCores = clamp(floor(minC), 1, 4) end
	local maxC = tonumber(data.maxCores or data.MaxCores)
	if maxC then CONFIG.MaxCores = clamp(floor(maxC), CONFIG.MinCores, 4) end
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
	return tostring(myRunId) .. "_" .. tostring(math.random(100000, 999999)) .. "_" .. tostring(nonceCounter) .. "_" .. tostring(floor(clock() * 1000) % 100000)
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
		clockOffset = floor(data.serverTime) - floor(os.time())
		lastClockSyncAt = clock()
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
		local tsStr = tostring(floor(os.time()) + clockOffset)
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
-- Parallel Actor Boot + VSync-Immune Sweep + 3-vs-4 Concurrency Probe
-- ============================================================================
local sharedKey = "DS_TIDE_SHARED_" .. tostring(myRunId)
local commEvents: { any } = {}

local function bootAndSweepActors(
	kernelSource: string,
	availableActors: number,
	secPerStep: number,
	secPerSalsa: number,
	selectedKernel: string,
	exactWeight: number,
	singleCoreHps: number,
	effTargetFps: number,
	calMaxSliceSec: number,
	maxBatchSteps: number,
	prevProfile: { [string]: any }?
): (boolean, any, { string }, { RBXScriptConnection }, number, number, { any }, number)
	if availableActors <= 0 or type(getactors) ~= "function" or type(run_on_actor) ~= "function" or type(create_comm_channel) ~= "function" then
		return false, nil, {}, {}, 1, singleCoreHps, {}, 1
	end
	local okReg, SharedTableRegistry = pcall(game.GetService, game, "SharedTableRegistry")
	if type(SharedTable) ~= "table" or not okReg or not SharedTableRegistry then
		return false, nil, {}, {}, 1, singleCoreHps, {}, 1
	end
	local okActors, actors = pcall(getactors)
	if not okActors or type(actors) ~= "table" or #actors == 0 then
		return false, nil, {}, {}, 1, singleCoreHps, {}, 1
	end

	local maxTryCores = clamp(CONFIG.MaxCores, CONFIG.MinCores, min(4, #actors))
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
		benchSliceSec = 0.0045,
	}
	for k = 1, 4 do
		local ks = tostring(k)
		initTable["h_" .. ks] = 0
		initTable["s_" .. ks] = 0
		initTable["bs_" .. ks] = 0
		initTable["bt_" .. ks] = 0
	end
	local maxCandidates = min(#actors, 16)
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
	local commByKey: { [string]: any } = {}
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
							if #readySlots >= maxTryCores and readyWaitCo and coroutine.status(readyWaitCo) == "suspended" then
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
							if areActiveSlotsExhausted(lid) then
								wakeMining()
							end
						end
					end
				end)
				connByKey[slotKey] = connObj
				commByKey[slotKey] = chObj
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
		local tOut = task.delay(0.35, function()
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
		local tOut = task.delay(0.25, function()
			if readyWaitCo and coroutine.status(readyWaitCo) == "suspended" then
				local co = readyWaitCo; readyWaitCo = nil; task.spawn(co)
			end
		end)
		coroutine.yield()
		readyWaitCo = nil
		pcall(task.cancel, tOut)
	end

	local readyCount = min(#readySlots, maxTryCores)
	if readyCount <= 0 then
		st.active = 0; st.runId = -1
		for _, c in ipairs(conns) do pcall(function() c:Disconnect() end) end
		return false, nil, {}, {}, 1, singleCoreHps, {}, 1
	end

	for idx, sk in ipairs(readySlots) do
		st[sk] = (idx <= readyCount) and idx or -1
	end

	local sweepResults: { any } = {}
	local optimalCores = 1
	local bestHps = singleCoreHps
	local detectedConcurrency = readyCount

	if isActive() then
		local testSliceSec = clamp(CONFIG.BenchPerFrameBudgetSec * 0.85, 0.0025, 0.0055)
		st.benchSliceSec = testSliceSec

		-- Warm-up frames for Actor 2MB buffer fault-in
		st.benchGen = 1
		st.benchActiveW = readyCount
		st.benchMode = 1
		RunService.Heartbeat:Wait()
		RunService.Heartbeat:Wait()

		local cpuHps1 = 0
		for k = 1, readyCount do
			if not isActive() then break end
			for i = 1, readyCount do
				local is = tostring(i)
				st["bs_" .. is] = 0
				st["bt_" .. is] = 0
			end
			st.benchGen = k + 10
			st.benchActiveW = k
			st.benchMode = 1

			local sweepStart = clock()
			local sweepFrames = 0
			local worstDt = 0
			local prevT = sweepStart
			while isActive() and (sweepFrames < 3 or (clock() - sweepStart) < CONFIG.BenchCoreSweepSec) and sweepFrames < 8 do
				RunService.Heartbeat:Wait()
				local nowF = clock()
				local fdt = nowF - prevT
				prevT = nowF
				if fdt > worstDt then worstDt = fdt end
				sweepFrames = sweepFrames + 1
			end
			local wallElapsed = max(clock() - sweepStart, 1e-4)
			st.benchMode = 0

			local totalSteps = 0
			local sumCpuSec = 0
			for i = 1, k do
				local is = tostring(i)
				totalSteps = totalSteps + (tonumber(st["bs_" .. is]) or 0)
				sumCpuSec = sumCpuSec + (tonumber(st["bt_" .. is]) or 0)
			end

			local avgActorCpuSec = max(sumCpuSec / k, testSliceSec * sweepFrames)
			local targetDuty = clamp(calMaxSliceSec * effTargetFps, 0.15, 0.92)
			-- VSync-immune CPU-normalized throughput across k cores
			local cpuNormBurstHps = (totalSteps / exactWeight) / max(avgActorCpuSec, 1e-4)
			local projectedHps = cpuNormBurstHps * targetDuty
			local sweepWallHps = (totalSteps / exactWeight) / wallElapsed

			if k == 1 then cpuHps1 = max(cpuNormBurstHps, 1e-6) end
			local scaling = cpuNormBurstHps / max(cpuHps1, 1e-6)
			local avgFpsK = sweepFrames / wallElapsed

			table.insert(sweepResults, {
				cores = k,
				totalHps = floor(sweepWallHps * 1000 + 0.5) / 1000,
				projectedHps = floor(projectedHps * 1000 + 0.5) / 1000,
				scalingFactor = floor(scaling * 100 + 0.5) / 100,
				avgFps = floor(avgFpsK * 10 + 0.5) / 10,
				worstDtMs = floor(worstDt * 10000 + 0.5) / 10,
			})
			debugLog(format("Sweep %dC: proj=%.2f H/s (%.2fx) wall=%.2f H/s avgFps=%.1f", k, projectedHps, scaling, sweepWallHps, avgFpsK))
		end
		st.benchMode = 0

		if #sweepResults > 0 then
			local bestProjHps = sweepResults[1].projectedHps
			optimalCores = 1
			local minSweepFps = max(16.0, effTargetFps * 0.72)
			for idx = 2, #sweepResults do
				local r = sweepResults[idx]
				if r.projectedHps > (bestProjHps * 1.02) and r.avgFps >= minSweepFps then
					bestProjHps = r.projectedHps
					optimalCores = r.cores
				end
			end

			-- Multi-frame saturation probe for 2/3-worker-thread cap on live Roblox clients
			if optimalCores >= 3 and readyCount >= 3 and isActive() then
				local probeSlice = clamp(calMaxSliceSec * 0.60, 0.0090, 0.0115)
				st.benchSliceSec = probeSlice

				local function probeWaveTime(kTest: number, framesCount: number): number
					for i = 1, kTest do st["bt_" .. tostring(i)] = 0 end
					st.benchGen = 90 + kTest + framesCount
					st.benchActiveW = kTest
					st.benchMode = 1
					local dtsProbe = table.create(framesCount, 0)
					local prevP = clock()
					for fi = 1, framesCount do
						RunService.Heartbeat:Wait()
						local curP = clock()
						dtsProbe[fi] = curP - prevP
						prevP = curP
					end
					st.benchMode = 0
					table.sort(dtsProbe)
					return dtsProbe[max(1, floor((#dtsProbe + 1) / 2))]
				end

				if optimalCores >= 4 and readyCount >= 4 then
					local frameDt3 = probeWaveTime(3, 3)
					local frameDt4 = probeWaveTime(4, 3)
					if frameDt4 >= (frameDt3 * 1.50) and frameDt4 >= (probeSlice * 1.80) then
						local confirmDt4 = probeWaveTime(4, 3)
						if confirmDt4 >= (frameDt3 * 1.50) and confirmDt4 >= (probeSlice * 1.80) then
							detectedConcurrency = 3
							optimalCores = 3
							debugLog(format("3-worker concurrency cap detected (3C=%.1fms vs 4C=%.1fms @ %.1fms slice) -> locked 3C", frameDt3 * 1000, confirmDt4 * 1000, probeSlice * 1000))
						else
							detectedConcurrency = 4
						end
					else
						detectedConcurrency = 4
					end
				end
				if optimalCores == 3 and isActive() then
					local frameDt2 = probeWaveTime(2, 3)
					local frameDt3c = probeWaveTime(3, 3)
					if frameDt3c >= (frameDt2 * 1.50) and frameDt3c >= (probeSlice * 1.80) then
						detectedConcurrency = 2
						optimalCores = 2
						debugLog(format("2-worker concurrency cap detected (2C=%.1fms vs 3C=%.1fms @ %.1fms slice) -> locked 2C", frameDt2 * 1000, frameDt3c * 1000, probeSlice * 1000))
					end
				end
			end

			if prevProfile and type(prevProfile.runtimeFeedback) == "table" and optimalCores >= 4 then
				local prevTherm = tonumber(prevProfile.runtimeFeedback.thermalDownscaleCount) or 0
				if prevTherm >= 3 and #sweepResults >= 3 then
					local r3 = sweepResults[3]
					if r3.projectedHps >= (bestProjHps * 0.90) then
						optimalCores = 3
					end
				end
			end

			local sel = sweepResults[optimalCores]
			if sel then bestHps = max(sel.projectedHps, sel.totalHps) end
		end

		if optimalCores < #readySlots then
			for idx = optimalCores + 1, #readySlots do
				local sk = readySlots[idx]
				if sk then
					st[sk] = -1
					if connByKey[sk] then
						pcall(function() connByKey[sk]:Disconnect() end)
					end
					if commByKey[sk] then
						pcall(function() commByKey[sk]:Destroy() end)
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
	local benchStartWall = clock()
	local prevProfile = loadSavedPerfProfile()

	-- 1) Sample ~8 baseline RenderStepped frames
	local dts: { number } = {}
	local sampleDone = false
	local sampleCo = coroutine.running()
	local sampleConn: RBXScriptConnection? = nil
	local startSampleAt = clock()

	sampleConn = RunService.RenderStepped:Connect(function(dt: number)
		if isActive() then table.insert(dts, clamp(dt, 0.001, 1.0)) end
		if (not isActive()) or #dts >= 8 or ((clock() - startSampleAt) >= 0.28 and #dts >= 3) then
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
		medianDt = dts[max(1, floor((#dts + 1) / 2))]
		p95Dt = dts[max(1, min(#dts, ceil(#dts * 0.90)))]
		maxDt = dts[#dts]
	end
	local baselineFps = 1.0 / clamp(medianDt, 0.001, 1.0)
	local jitter = maxDt / max(medianDt, 0.001)
	local engineFrameSec = clamp(medianDt * 0.22, 0.0015, 0.0140)
	if medianDt > 0.020 then
		engineFrameSec = clamp(medianDt * 0.42, 0.0035, 0.0180)
	end

	baselineFpsGlobal = baselineFps
	engineFrameSecGlobal = engineFrameSec
	currentFps = baselineFps
	emaDt = medianDt
	effectiveTargetFps = computeEffectiveTargetFps(baselineFps)
	CONFIG.TargetDeadbandLowFps = max(CONFIG.ResumeAtFps + 1, effectiveTargetFps - 0.8)
	CONFIG.BoostAboveFps = effectiveTargetFps
	calibratedMaxSliceSec = computeCalibratedCeiling(baselineFps, engineFrameSec, effectiveTargetFps)

	-- 2) Run Module 1 Kernel A/B + KAT Benchmark
	local kRes = kernelMod.benchmarkKernels(RunService, isActive, CONFIG.BenchPerFrameBudgetSec, dynamicMaxBatchCap)

	-- 3) Parallel Actor Sweep + 3-vs-4 Concurrency Probe
	local availableActors = 0
	if type(getactors) == "function" and type(run_on_actor) == "function" and type(create_comm_channel) == "function" and type(SharedTable) == "table" then
		local okReg, reg = pcall(game.GetService, game, "SharedTableRegistry")
		if okReg and reg then
			local okActors, actors = pcall(getactors)
			if okActors and type(actors) == "table" then availableActors = #actors end
		end
	end

	local hasActors, st, readySlots, actorConns, recCores, peakHps, coreSweep, detectedConcurrency = bootAndSweepActors(
		kernelSource,
		availableActors,
		kRes.secPerStep,
		kRes.secPerSalsa,
		kRes.selectedKernel,
		kRes.exactStepWeight,
		kRes.singleCoreHps,
		effectiveTargetFps,
		calibratedMaxSliceSec,
		dynamicMaxBatchCap,
		prevProfile
	)

	-- 4) Calibrate initial slice & chunk size
	local learnedSoftMs = (prevProfile and type(prevProfile.runtimeFeedback) == "table")
		and tonumber(prevProfile.runtimeFeedback.learnedSoftCeilingMs) or nil

	local startSlice = clamp(calibratedMaxSliceSec * 0.58, CONFIG.MinSliceSec * 2.0, calibratedMaxSliceSec)
	if learnedSoftMs and learnedSoftMs >= 1.2 then
		startSlice = clamp((learnedSoftMs / 1000) * 0.88, CONFIG.MinSliceSec, calibratedMaxSliceSec)
	elseif baselineFps >= 52 and jitter < 2.2 then
		startSlice = clamp(calibratedMaxSliceSec * 0.65, CONFIG.MinSliceSec * 2.5, calibratedMaxSliceSec)
	elseif baselineFps < 20 then
		startSlice = CONFIG.LowFpsSliceSec
	end
	adaptiveSliceSec = startSlice
	fastWarmupUntil = 0

	local nonceChunkSize = clamp(round(max(8, peakHps * 2.5)), 8, 256)
	if hasActors and st then
		st.chunkSize = nonceChunkSize
		st.maxBatchSteps = kRes.maxBatchSteps
		SharedTable.increment(st, "jobEpoch", 1)
		SharedTable.increment(st, "ctrlEpoch", 1)
		kRes.reusableBuffers = nil -- Free main-thread 2MB buffers
	end

	local prevFeedback = (prevProfile and type(prevProfile.runtimeFeedback) == "table") and prevProfile.runtimeFeedback or {}
	local prevPeakSustained = tonumber(prevFeedback.peakSustainedHps) or 0
	local benchDurationMs = floor((clock() - benchStartWall) * 10000 + 0.5) / 10

	local profileJson = {
		schemaVersion = 3,
		deviceId = deviceId,
		deviceType = deviceType,
		updatedAt = os.time(),
		benchDurationMs = benchDurationMs,
		baseline = {
			baselineFps = floor(baselineFps * 10 + 0.5) / 10,
			medianDtMs = floor(medianDt * 10000 + 0.5) / 10,
			p95DtMs = floor(p95Dt * 10000 + 0.5) / 10,
			jitter = floor(jitter * 100 + 0.5) / 100,
			engineFrameMs = floor(engineFrameSec * 10000 + 0.5) / 10,
			effectiveTargetFps = effectiveTargetFps,
		},
		vmProfile = {
			nativeJitSupported = nativeJitSupported,
			dynamicMaxBatchCap = dynamicMaxBatchCap,
			nativeLikely = kRes.nativeLikely,
			selectedKernel = kRes.selectedKernel,
			katPassed = kRes.katPassed,
			availableActors = availableActors,
			usableActors = #readySlots,
			detectedConcurrency = detectedConcurrency,
		},
		singleCore = {
			secPerShaUs = floor(kRes.secPerShaBlock * 1e7 + 0.5) / 10,
			secPerSalsaUs = floor(kRes.secPerSalsa * 1e7 + 0.5) / 10,
			secPerPhase3Us = floor(kRes.secPerPhase3 * 1e7 + 0.5) / 10,
			secPerPhase4Us = floor(kRes.secPerPhase4 * 1e7 + 0.5) / 10,
			secPerStepUs = floor(kRes.secPerStep * 1e7 + 0.5) / 10,
			exactStepWeight = floor(kRes.exactStepWeight * 10 + 0.5) / 10,
			hps = floor(kRes.singleCoreHps * 1000 + 0.5) / 1000,
		},
		coreSweep = coreSweep,
		selected = {
			optimalCores = hasActors and recCores or 1,
			measuredPeakHps = floor(peakHps * 1000 + 0.5) / 1000,
			startSliceMs = floor(startSlice * 10000 + 0.5) / 10,
			maxSliceMs = floor(calibratedMaxSliceSec * 10000 + 0.5) / 10,
			nonceChunkSize = nonceChunkSize,
			maxBatchSteps = kRes.maxBatchSteps,
		},
		runtimeFeedback = {
			lastSustainedHps = tonumber(prevFeedback.lastSustainedHps) or 0,
			peakSustainedHps = max(prevPeakSustained, floor(peakHps * 1000 + 0.5) / 1000),
			learnedSoftCeilingMs = learnedSoftMs or 0,
			thermalDownscaleCount = tonumber(prevFeedback.thermalDownscaleCount) or 0,
		},
	}

	activePerfProfile = profileJson
	savePerfProfileJson(profileJson)

	debugLog(format(
		"Bench (%s): fps=%.1f target=%.1f kernel=%s kat=%s 1C=%.2fH/s best=%dC(conc=%d,%.2fH/s) start=%.1fms max=%.1fms",
		deviceType, baselineFps, effectiveTargetFps, kRes.selectedKernel, tostring(kRes.katPassed),
		kRes.singleCoreHps, hasActors and recCores or 1, detectedConcurrency, peakHps,
		startSlice * 1000, calibratedMaxSliceSec * 1000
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
	local shareDrainBurst = 0

	while isActive() do
		if not bridgeOnline then
			local _, cfgChanged = fetchRemoteConfig(lastConfigFetchAt < 0)
			if cfgChanged then
				clockOffset = 0; lastClockSyncAt = 0; pendingShares = {}; telemetrySent = false
			end

			local clockOk = (lastClockSyncAt > 0 and not cfgChanged) or syncBridgeClock()
			local ok, data = false, nil
			if clockOk then
				if not telemetrySent then
					local okTel = httpCall("POST", "/telemetry", {
						deviceId = deviceId,
						native = nativeJitSupported,
					})
					if okTel then telemetrySent = true end
				end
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
					local waitGh = clamp(CONFIG.RetryDelaySec - (clock() - lastConfigFetchAt), 0.5, CONFIG.RetryDelaySec)
					waitEventWithTimeout(netWakeEvent, waitGh)
				end
			end
		else
			if (clock() - lastClockSyncAt) > CONFIG.ClockResyncSec then
				syncBridgeClock()
			end
			if not telemetrySent then
				local okTel = httpCall("POST", "/telemetry", {
					deviceId = deviceId,
					native = nativeJitSupported,
				})
				if okTel then telemetrySent = true end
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
			local allExhausted = areActiveSlotsExhausted(jobLeaseId)

			local bodyPayload: { [string]: any } = {
				deviceId = deviceId,
				type = deviceType,
				fps = floor(currentFps * 10) / 10,
				budgetPct = budgetPct,
				state = stateTag,
				rateHps = floor(liveRateHps * 1000 + 0.5) / 1000,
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

				if #pendingShares > 0 and poolOnline and not globalPaused and shareDrainBurst < 6 then
					shareDrainBurst = shareDrainBurst + 1
				elseif needLease and poolOnline and not globalPaused then
					shareDrainBurst = 0
					waitEventWithTimeout(netWakeEvent, min(0.75, CONFIG.HeartbeatSec))
				elseif not currentJob and poolOnline and not globalPaused then
					shareDrainBurst = 0
					waitEventWithTimeout(netWakeEvent, min(1.0, CONFIG.HeartbeatSec))
				else
					shareDrainBurst = 0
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
	nativeJitSupported = checkSilentNativeSupport()
	dynamicMaxBatchCap = nativeJitSupported and 1024 or 16
	local kernelSource, kernelMod = loadKernelModuleSource(nativeJitSupported)
	if not isActive() or not kernelSource or not kernelMod then
		releaseBenchmarkGate()
		reportStartupOnce(false)
		return
	end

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
				for _, ev in ipairs(commEvents) do pcall(function() ev:Destroy() end) end
				table.clear(commEvents)
			end
		end
	else
		bootedWorkerCores = 1; activeWorkerCores = 1; parallelMode = false
	end

	releaseBenchmarkGate()

	local lastProfilePersistAt = clock()
	local function maybePersistRuntimeFeedback(now: number)
		if activePerfProfile and (now - lastProfilePersistAt) >= 45.0 then
			lastProfilePersistAt = now
			local rf = activePerfProfile.runtimeFeedback
			if type(rf) == "table" then
				local roundedLive = floor(liveRateHps * 1000 + 0.5) / 1000
				rf.lastSustainedHps = roundedLive
				rf.peakSustainedHps = max(tonumber(rf.peakSustainedHps) or 0, roundedLive)
				rf.learnedSoftCeilingMs = floor((softCeilingSlice or adaptiveSliceSec) * 10000 + 0.5) / 10
				rf.thermalDownscaleCount = thermalDownscaleCount
				activePerfProfile.updatedAt = os.time()
				savePerfProfileJson(activePerfProfile)
			end
		end
	end

	if hasActors and st then
		local lastPollAt = clock()
		local lastSlotH = table.create(4, 0)
		local lastSlotS = table.create(4, 0)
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
			local allExhausted = areActiveSlotsExhausted(jobLeaseId)
			local canRun = bridgeOnline and poolOnline and (not globalPaused) and (sliceBudgetSec > 0) and (currentJob ~= nil) and (not allExhausted)

			local ctrlChanged = false
			local jobChanged = false
			if canRun and currentJob then
				if not isMiningActive and fastWarmupUntil == 0 then
					fastWarmupUntil = clock() + 12.0
				end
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

			local now = clock()
			local dtPoll = now - lastPollAt
			if dtPoll >= 0.30 then
				local dHashes, dSteps = 0, 0
				for k = 1, bootedWorkerCores do
					local ks = tostring(k)
					local ch = tonumber(st["h_" .. ks]) or 0
					local cs10 = tonumber(st["s_" .. ks]) or 0
					if ch > lastSlotH[k] then dHashes = dHashes + (ch - lastSlotH[k]); lastSlotH[k] = ch end
					if cs10 > lastSlotS[k] then dSteps = dSteps + ((cs10 - lastSlotS[k]) / 10); lastSlotS[k] = cs10 end
				end
				local curHits = tonumber(st.hits) or 0
				local dHits = max(0, curHits - lastHits)
				lastHits = curHits; lastPollAt = now

				pendingHashes = pendingHashes + dHashes
				pendingHits = pendingHits + dHits
				if dSteps > 0 then
					local instRate = (dSteps / stepWeight) / dtPoll
					liveRateHps = (liveRateHps <= 0) and instRate or ((liveRateHps * 0.78) + (instRate * 0.22))
				elseif liveRateHps > 0 then
					liveRateHps = (liveRateHps < 0.005) and 0 or (liveRateHps * 0.72)
				end
				maybePersistRuntimeFeedback(now)
			end

			waitEventWithTimeout(mineWakeEvent, 0.25)
		end

		st.active = 0; st.runId = -1
		SharedTable.increment(st, "ctrlEpoch", 1)
		return
	end

	-- Single-Core Native Engine Fallback
	local engine = kernelMod.createEngine(
		function(jobId: string, nonceHex: string, resultHex: string)
			pendingHits = pendingHits + 1
			if jobId ~= "" and #pendingShares < 16 then
				table.insert(pendingShares, { jobId = jobId, nonce = nonceHex, result = resultHex })
				wakeNetwork()
			end
		end,
		kRes.reusableBuffers,
		kRes.secPerStep,
		kRes.secPerSalsa,
		(kRes.selectedKernel == "unrolled"),
		dynamicMaxBatchCap,
		false
	)

	local activeJobVer, activeLeaseId, activeBlob = -1, -1, ""
	local nonce, nonceEnd = 0, 0
	local lastCycleEndAt = clock()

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
			lastCycleEndAt = clock()
			waitEventWithTimeout(mineWakeEvent, 0.25)
		else
			if not isMiningActive and fastWarmupUntil == 0 then
				fastWarmupUntil = clock() + 12.0
			end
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
				sliceBudgetSec, nonce, nonceEnd, 1, checkStopOnBoundary, isActive, false
			)
			nonce = nextNonce
			if exhausted then
				exhaustedLeaseId = activeLeaseId; exhaustedSlotFlags = { [1] = true }; exhaustedSlotCount = 1; needLease = true; wakeNetwork()
			end

			local nowEnd = clock()
			local cycleWall = max(nowEnd - lastCycleEndAt, 0.001)
			lastCycleEndAt = nowEnd
			pendingHashes = pendingHashes + sliceCount
			if sliceSteps > 0 then
				local instRate = (sliceSteps / stepWeight) / cycleWall
				liveRateHps = (liveRateHps <= 0) and instRate or ((liveRateHps * 0.78) + (instRate * 0.22))
			elseif liveRateHps > 0 then
				liveRateHps = (liveRateHps < 0.005) and 0 or (liveRateHps * 0.72)
			end
			maybePersistRuntimeFeedback(nowEnd)

			for _ = 0, frameSkip do
				if not isActive() then break end
				RunService.Heartbeat:Wait()
			end
		end
	end
end)
