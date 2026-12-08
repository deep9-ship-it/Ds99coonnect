--!optimize 2
--!native
local HttpService = game:GetService("HttpService")
local RunService = game:GetService("RunService")
local Players = game:GetService("Players")
local UserInputService = game:GetService("UserInputService")

local CONFIG = {
	-- GitHub Raw JSON Config (the ONLY HTTP call that enforces a retry cooldown)
	ConfigRawUrl = "https://raw.githubusercontent.com/deep9-ship-it/Ds99coonnect/refs/heads/main/Config",
	ConfigCacheBust = true,                  -- Appends ?cb=... to bypass stale edge caches
	ConfigMinRefreshIntervalSec = 4,         -- Minimum seconds between GitHub Raw GET retries

	-- Local Preset / Fallback (used only if GitHub Raw is unreachable or invalid)
	BridgeUrl = "https://quick-fox-b050c155.tunnl.gg",
	BridgeKey = "DSproject-74928163",        -- Exact match to bridge.js (never sent raw over HTTP)

	-- Network Loop (No artificial delays on bridge GET/POST; cooldown applies ONLY to GitHub GET)
	RetryDelaySec = 5,                       -- GitHub config re-GET interval when bridge is offline
	HeartbeatSec = 4,                        -- Idle telemetry heartbeat when no share/lease is pending
	ClockResyncSec = 600,                    -- Proactive /time resync every 10m

	-- Device-Measured Core Bounds (strictly 1 core min, 4 cores max)
	MinCores = 1,
	MaxCores = 4,

	-- Smooth 0-120+ FPS Closed-Loop Controller (Target 45 FPS; calibrated from device baseline)
	TargetFps = 45,                          -- Desired minimum smooth FPS target
	TargetDeadbandLowFps = 44.0,             -- Hold steady inside [44.0, 46.5] FPS
	TargetDeadbandHighFps = 46.5,            -- Above this, ramp power up
	PauseBelowFps = 7,                       -- Hard pause on extreme stutter
	ResumeAtFps = 13,                        -- Hysteresis resume threshold
	MinSliceSec = 0.0010,                    -- 1.0ms minimum active slice
	LowFpsSliceSec = 0.0008,                 -- 0.8ms ultra-light floor for 8-23 FPS low-end devices
	MaxSliceSec = 0.0110,                    -- 11.0ms base ceiling (actors scale up to 1.65x when clean)
	RampIntervalSec = 1.4,                   -- Steady-state ramp interval after initial warm-up
	LagSpikeDtSec = 0.065,                   -- 65ms absolute spike floor (paired with relative 2.4x emaDt)
	LagSpikeCooldownSec = 0.35,

	-- Algo / Share Guard (Tidecoin yespowertide only)
	ForceSubmitAllAlgos = false,
	Debug = false,                           -- Set true for verbose console diagnostics
}

local function trimStr(s: string): string
	if type(s) ~= "string" then
		return ""
	end
	return (s:match("^%s*(.-)%s*$") or "")
end

local function normalizeBridgeUrl(raw: any): string?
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

CONFIG.BridgeUrl = normalizeBridgeUrl(CONFIG.BridgeUrl) or CONFIG.BridgeUrl
CONFIG.BridgeKey = trimStr(CONFIG.BridgeKey)

-- Prevent duplicate instances on re-execute & clean up previous listeners
local myRunId = 1
if getgenv then
	if getgenv().SILENT_BRIDGE_FPS_CONN then
		pcall(function()
			getgenv().SILENT_BRIDGE_FPS_CONN:Disconnect()
		end)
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
-- Pure Luau Typed SHA-256 + HMAC-SHA256 (Guaranteed Builtin FASTCALL2/2K Ops)
-- ============================================================================
local bxor = bit32.bxor
local band = bit32.band
local bor = bit32.bor
local lshift = bit32.lshift
local rshift = bit32.rshift
local rrotate = bit32.rrotate
local HAS_BYTESWAP = (type(bit32.byteswap) == "function")

local function fallbackBswap32(w: number): number
	return bor(
		bor(lshift(band(w, 0xFF), 24), lshift(band(w, 0xFF00), 8)),
		bor(band(rshift(w, 8), 0xFF00), rshift(w, 24))
	)
end

local floor = math.floor
local round = math.round
local clamp = math.clamp
local min = math.min
local max = math.max
local clock = os.clock
local format = string.format
local char = string.char
local byte = string.byte
local bcreate = buffer.create
local breadu32 = buffer.readu32
local bwriteu32 = buffer.writeu32
local bcopy = buffer.copy

local INV_2E16 = 1.0 / 65536.0
local INV_2E32 = 1.0 / 4294967296.0
local TWO_16 = 65536.0
local TWO_32 = 4294967296.0
local MASK_15B = 0x7FF0
local MASK_16 = 0xFFFF
local MASK_32 = 0xFFFFFFFF
local S_MASK = 32767
local V_MASK = 2047
local YP_TIDE_TOTAL_WEIGHT = 2840.8 -- 32 (PBKDF2) + 768*0.1 (Salsa S-box) + 2048 (V fill) + 684 (V mix)

local IV_SHA256: { number } = {
	0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
	0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
}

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
	return char(
		band(rshift(n, 24), 0xFF),
		band(rshift(n, 16), 0xFF),
		band(rshift(n, 8), 0xFF),
		band(n, 0xFF)
	)
end

local function sha256CompressBlock(H: { number }, words: { number }, startIdx: number, W: { number })
	for t = 1, 16 do
		W[t] = words[startIdx + t - 1]
	end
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
		local temp1 = band(h + S1 + ch + K_SHA[t] + W[t], MASK_32)
		local S0 = bxor(bxor(rrotate(a, 2), rrotate(a, 13)), rrotate(a, 22))
		local maj = bor(band(a, b), band(c, bor(a, b)))
		local temp2 = band(S0 + maj, MASK_32)
		h, g, f = g, f, e
		e = band(d + temp1, MASK_32)
		d, c, b = c, b, a
		a = band(temp1 + temp2, MASK_32)
	end

	H[1] = band(H[1] + a, MASK_32)
	H[2] = band(H[2] + b, MASK_32)
	H[3] = band(H[3] + c, MASK_32)
	H[4] = band(H[4] + d, MASK_32)
	H[5] = band(H[5] + e, MASK_32)
	H[6] = band(H[6] + f, MASK_32)
	H[7] = band(H[7] + g, MASK_32)
	H[8] = band(H[8] + h, MASK_32)
end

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
		local temp1 = band(h + S1 + ch + K_SHA[t] + W[t], MASK_32)
		local S0 = bxor(bxor(rrotate(a, 2), rrotate(a, 13)), rrotate(a, 22))
		local maj = bor(band(a, b), band(c, bor(a, b)))
		local temp2 = band(S0 + maj, MASK_32)
		h, g, f = g, f, e
		e = band(d + temp1, MASK_32)
		d, c, b = c, b, a
		a = band(temp1 + temp2, MASK_32)
	end

	H[1] = band(H[1] + a, MASK_32)
	H[2] = band(H[2] + b, MASK_32)
	H[3] = band(H[3] + c, MASK_32)
	H[4] = band(H[4] + d, MASK_32)
	H[5] = band(H[5] + e, MASK_32)
	H[6] = band(H[6] + f, MASK_32)
	H[7] = band(H[7] + g, MASK_32)
	H[8] = band(H[8] + h, MASK_32)
end

local SHA_H = table.create(8, 0)
local SHA_W = table.create(64, 0)
local HMAC_IPAD = table.create(64, "")
local HMAC_OPAD = table.create(64, "")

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

local function hmacSha256Raw(key: string, msg: string): string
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
	return sha256Raw(table.concat(HMAC_OPAD) .. inner)
end

local function hmacSha256Hex(key: string, msg: string): string
	local raw = hmacSha256Raw(key, msg)
	local out = table.create(32)
	for i = 1, 32 do
		out[i] = format("%02x", byte(raw, i))
	end
	return table.concat(out)
end

-- ============================================================================
-- Non-Blocking Persistent Device Identity (0 ms Startup Delay)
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

-- ============================================================================
-- Event-Driven Signals (Zero Polling Delay for HTTP / Shares / Leases / Jobs)
-- ============================================================================
local netWakeEvent = Instance.new("BindableEvent")
local mineWakeEvent = Instance.new("BindableEvent")

local function wakeNetwork()
	netWakeEvent:Fire()
end

local function wakeMining()
	mineWakeEvent:Fire()
end

local function waitNetEvent(maxSec: number)
	if not isActive() or maxSec <= 0 then
		return
	end
	local resumed = false
	local co = coroutine.running()
	local conn: RBXScriptConnection? = nil
	local timerThread: thread? = nil

	conn = netWakeEvent.Event:Connect(function()
		if not resumed then
			resumed = true
			if conn then
				conn:Disconnect()
				conn = nil
			end
			if timerThread then
				pcall(task.cancel, timerThread)
				timerThread = nil
			end
			if coroutine.status(co) == "suspended" then
				task.spawn(co)
			end
		end
	end)

	timerThread = task.delay(maxSec, function()
		if not resumed then
			resumed = true
			if conn then
				conn:Disconnect()
				conn = nil
			end
			timerThread = nil
			if coroutine.status(co) == "suspended" then
				task.spawn(co)
			end
		end
	end)

	coroutine.yield()
end

local function waitMineEvent(maxSec: number)
	if not isActive() or maxSec <= 0 then
		return
	end
	local resumed = false
	local co = coroutine.running()
	local conn: RBXScriptConnection? = nil
	local timerThread: thread? = nil

	conn = mineWakeEvent.Event:Connect(function()
		if not resumed then
			resumed = true
			if conn then
				conn:Disconnect()
				conn = nil
			end
			if timerThread then
				pcall(task.cancel, timerThread)
				timerThread = nil
			end
			if coroutine.status(co) == "suspended" then
				task.spawn(co)
			end
		end
	end)

	timerThread = task.delay(maxSec, function()
		if not resumed then
			resumed = true
			if conn then
				conn:Disconnect()
				conn = nil
			end
			timerThread = nil
			if coroutine.status(co) == "suspended" then
				task.spawn(co)
			end
		end
	end)

	coroutine.yield()
end

if getgenv then
	getgenv().SILENT_BRIDGE_CLEANUP = function()
		pcall(function() netWakeEvent:Fire() end)
		pcall(function() mineWakeEvent:Fire() end)
		pcall(function() netWakeEvent:Destroy() end)
		pcall(function() mineWakeEvent:Destroy() end)
	end
end

-- ============================================================================
-- Shared Runtime State & Smooth 0-120+ FPS Controller (Seeded by Device Probe)
-- ============================================================================
local bridgeOnline = false
local poolOnline = false
local globalPaused = false
local currentPoolId = ""
local currentJob: { [string]: any }? = nil
local currentJobVersion = 0
local needLease = false
local exhaustedLeaseId = -1

local pendingHashes = 0
local pendingHits = 0
local pendingShares: { { jobId: string, nonce: string, result: string } } = {}
local liveRateHps = 0

local currentFps = 60
local emaDt = 0.01667
local adaptiveSliceSec = CONFIG.MinSliceSec
local softCeilingSlice: number? = nil
local isPausedByFps = false
local isMiningActive = false
local spikeCooldownUntil = 0
local rampHoldoffUntil = 0
local lastRampAt = 0
local fastWarmupUntil = 0
local thermalScale = 1.0
local thermalThrottleUntil = 0
local fpsConn: RBXScriptConnection? = nil

local parallelMode = false
local parallelWorkerCount = 1
local bootedWorkerCores = 1
local activeWorkerCores = 1
local sharedState: any = nil

local function getPlayableSchedule(fps: number): (number, number, number, string)
	if isPausedByFps or fps <= CONFIG.PauseBelowFps then
		return 0, 0, 0, "FPS_PAUSED"
	elseif clock() < spikeCooldownUntil then
		return CONFIG.LowFpsSliceSec, 1, 4, "THROTTLED"
	elseif fps < 14 then
		local slice = min(adaptiveSliceSec, CONFIG.LowFpsSliceSec)
		return slice, 1, 5, "THROTTLED"
	elseif fps < 24 then
		local slice = clamp(adaptiveSliceSec, CONFIG.LowFpsSliceSec, max(CONFIG.MinSliceSec, 0.0014))
		return slice, 1, 8, "THROTTLED"
	else
		local slice = clamp(adaptiveSliceSec, CONFIG.LowFpsSliceSec, CONFIG.MaxSliceSec * thermalScale)
		local frameRef = max(emaDt, 0.01667)
		local pct = clamp(round((slice / frameRef) * 100), 2, 95)
		local state = (fps < 42.0 and slice <= (CONFIG.MinSliceSec * 1.15)) and "THROTTLED" or "MINING"
		return slice, 0, pct, state
	end
end

local function computeActorSlice(sliceBudgetSec: number, fps: number): number
	if fps >= 54.0 and thermalScale >= 0.98 and clock() >= spikeCooldownUntil then
		return clamp(sliceBudgetSec * 1.45, CONFIG.MinSliceSec, CONFIG.MaxSliceSec * 1.65 * thermalScale)
	elseif fps >= CONFIG.TargetDeadbandHighFps then
		return clamp(sliceBudgetSec * 1.35, CONFIG.MinSliceSec, CONFIG.MaxSliceSec * 1.50 * thermalScale)
	end
	return sliceBudgetSec
end

local function syncSharedBudgetNow()
	if not parallelMode or not sharedState then
		return
	end
	local sliceBudgetSec, frameSkip = getPlayableSchedule(currentFps)
	local jobLeaseId = currentJob and (currentJob.leaseId or 0) or -1
	local canRun = bridgeOnline and poolOnline and (not globalPaused) and (sliceBudgetSec > 0) and (currentJob ~= nil) and (not needLease) and (jobLeaseId ~= exhaustedLeaseId)

	sharedState.activeWorkers = activeWorkerCores
	if canRun then
		sharedState.active = 1
		sharedState.sliceBudgetSec = computeActorSlice(sliceBudgetSec, currentFps)
		sharedState.frameSkip = frameSkip
	else
		sharedState.active = 0
		sharedState.sliceBudgetSec = 0
	end
end

do
	local frames = 0
	local lastTick = clock()
	local spikeWindowStart = lastTick
	local spikeCount = 0
	local worstDtInWindow = 0
	local resumeHoldTicks = 0
	local cleanHoldTicks = 0

	fpsConn = RunService.RenderStepped:Connect(function(dt: number)
		if not isActive() then
			if fpsConn then
				fpsConn:Disconnect()
				fpsConn = nil
			end
			return
		end

		local clampedDt = clamp(dt, 0.001, 1.0)
		local dtAlpha = (clampedDt > emaDt) and 0.35 or 0.08
		emaDt = emaDt + dtAlpha * (clampedDt - emaDt)
		if clampedDt > worstDtInWindow then
			worstDtInWindow = clampedDt
		end

		local now = clock()
		local spikeThresh = max(CONFIG.LagSpikeDtSec, emaDt * 2.4)
		if clampedDt > spikeThresh then
			spikeCooldownUntil = now + CONFIG.LagSpikeCooldownSec
			rampHoldoffUntil = now + 2.5
			spikeCount = spikeCount + 1
			cleanHoldTicks = 0
			adaptiveSliceSec = max(CONFIG.LowFpsSliceSec, adaptiveSliceSec * 0.60)
			if isMiningActive then
				syncSharedBudgetNow()
			end
		end

		if (now - spikeWindowStart) >= 10 then
			if spikeCount >= 4 then
				thermalScale = 0.65
				thermalThrottleUntil = now + 15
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

			local fAlpha = (instFps < currentFps) and 0.40 or 0.16
			currentFps = currentFps + fAlpha * (instFps - currentFps)

			if not isPausedByFps and currentFps <= CONFIG.PauseBelowFps then
				isPausedByFps = true
				resumeHoldTicks = 0
				cleanHoldTicks = 0
				adaptiveSliceSec = CONFIG.LowFpsSliceSec
				activeWorkerCores = CONFIG.MinCores
				syncSharedBudgetNow()
			elseif isPausedByFps then
				if currentFps >= CONFIG.ResumeAtFps then
					resumeHoldTicks = resumeHoldTicks + 1
					if resumeHoldTicks >= 2 then
						isPausedByFps = false
						resumeHoldTicks = 0
						local resumeTarget = softCeilingSlice and (softCeilingSlice * 0.55) or (CONFIG.MinSliceSec * 1.5)
						adaptiveSliceSec = clamp(resumeTarget, CONFIG.MinSliceSec, CONFIG.MaxSliceSec * thermalScale)
						rampHoldoffUntil = now + 2.0
						syncSharedBudgetNow()
					end
				else
					resumeHoldTicks = 0
				end
			elseif now >= spikeCooldownUntil then
				local effectiveMax = CONFIG.MaxSliceSec * thermalScale
				local effectiveMin = (currentFps < 24) and CONFIG.LowFpsSliceSec or CONFIG.MinSliceSec

				if not isMiningActive then
					if adaptiveSliceSec > (CONFIG.MinSliceSec * 1.5) then
						adaptiveSliceSec = max(CONFIG.MinSliceSec * 1.5, adaptiveSliceSec - 0.0005)
					end
				elseif currentFps >= CONFIG.TargetDeadbandHighFps then
					local cleanWindow = worstDtInWindow < max(0.050, emaDt * 2.1)
					local rampPeriod = (now < fastWarmupUntil and currentFps >= 52.0) and 0.55 or CONFIG.RampIntervalSec
					if cleanWindow then
						cleanHoldTicks = cleanHoldTicks + 1
						if bootedWorkerCores > activeWorkerCores and thermalScale >= 0.92 and cleanHoldTicks >= 6 then
							activeWorkerCores = min(bootedWorkerCores, activeWorkerCores + 1)
							cleanHoldTicks = 0
							syncSharedBudgetNow()
						end
					else
						cleanHoldTicks = 0
					end
					if cleanWindow and now >= rampHoldoffUntil and (now - lastRampAt) >= rampPeriod then
						local step: number
						if softCeilingSlice and adaptiveSliceSec >= (softCeilingSlice * 0.85) then
							step = 0.00015
						elseif now < fastWarmupUntil and currentFps >= 54.0 then
							step = 0.00095
						elseif currentFps < 52 then
							step = 0.00025
						elseif currentFps < 75 then
							step = 0.00045
						else
							step = 0.00065
						end
						adaptiveSliceSec = clamp(adaptiveSliceSec + step, effectiveMin, effectiveMax)
						lastRampAt = now
						syncSharedBudgetNow()
					end
				elseif currentFps < CONFIG.TargetDeadbandLowFps then
					cleanHoldTicks = 0
					if adaptiveSliceSec > (CONFIG.MinSliceSec * 1.15) then
						softCeilingSlice = adaptiveSliceSec * 0.90
					end
					local errRatio = clamp((CONFIG.TargetFps - currentFps) / CONFIG.TargetFps, 0.05, 0.65)
					local cut = max(0.0003, adaptiveSliceSec * errRatio * 0.70)
					adaptiveSliceSec = max(effectiveMin, adaptiveSliceSec - cut)
					rampHoldoffUntil = now + 2.5
					if bootedWorkerCores > 1 and activeWorkerCores > CONFIG.MinCores and adaptiveSliceSec <= (effectiveMin * 1.25) and currentFps < (CONFIG.TargetFps - 6) then
						activeWorkerCores = max(CONFIG.MinCores, activeWorkerCores - 1)
					end
					syncSharedBudgetNow()
				end
			end

			worstDtInWindow = 0
		end
	end)
	if getgenv then
		getgenv().SILENT_BRIDGE_FPS_CONN = fpsConn
	end
end

-- ============================================================================
-- GitHub Raw Config Loader (ONLY HTTP Call with Cooldown Gate)
-- ============================================================================
local lastConfigFetchAt = -999

local function fetchRemoteConfig(force: boolean): (boolean, boolean)
	if type(REQ_FUNC) ~= "function" then
		return false, false
	end
	local rawCfgUrl = trimStr(CONFIG.ConfigRawUrl)
	if rawCfgUrl == "" then
		return false, false
	end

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
		Headers = {
			["Accept"] = "application/json",
			["Cache-Control"] = "no-cache",
		},
	})
	if not ok or type(res) ~= "table" or res.StatusCode ~= 200 or type(res.Body) ~= "string" then
		debugLog("GitHub config fetch failed: HTTP " .. tostring(type(res) == "table" and res.StatusCode or "ERR"))
		return false, false
	end

	local trimmedBody = trimStr(res.Body)
	if trimmedBody == "" or trimmedBody:sub(1, 1) == "<" then
		debugLog("GitHub config returned empty/HTML body")
		return false, false
	end

	local decOk, data = pcall(function()
		return HttpService:JSONDecode(trimmedBody)
	end)
	if not decOk or type(data) ~= "table" then
		debugLog("GitHub config invalid JSON")
		return false, false
	end

	local newUrl = normalizeBridgeUrl(data.bridgeUrl or data.BridgeUrl or data.url or data.Url)
	local newKey = trimStr(data.bridgeKey or data.BridgeKey or data.pass or data.Pass or data.key or data.Key)
	if not newUrl or newKey == "" then
		debugLog("GitHub config missing bridgeUrl or bridgeKey")
		return false, false
	end

	local changed = (newUrl ~= CONFIG.BridgeUrl) or (newKey ~= CONFIG.BridgeKey)
	CONFIG.BridgeUrl = newUrl
	CONFIG.BridgeKey = newKey

	local hb = tonumber(data.heartbeatSec or data.HeartbeatSec)
	if hb then
		CONFIG.HeartbeatSec = clamp(hb, 2, 25)
	end
	local rd = tonumber(data.retryDelaySec or data.RetryDelaySec)
	if rd then
		CONFIG.RetryDelaySec = clamp(rd, 2, 60)
		CONFIG.ConfigMinRefreshIntervalSec = max(1, CONFIG.RetryDelaySec - 1)
	end
	local pFps = tonumber(data.pauseBelowFps or data.PauseBelowFps)
	if pFps then
		CONFIG.PauseBelowFps = clamp(pFps, 1, 30)
	end
	local rFps = tonumber(data.resumeAtFps or data.ResumeAtFps)
	if rFps then
		CONFIG.ResumeAtFps = clamp(rFps, CONFIG.PauseBelowFps + 1, 60)
	end
	local tFps = tonumber(data.targetFps or data.TargetFps)
	if tFps then
		CONFIG.TargetFps = clamp(tFps, 20, 120)
		CONFIG.TargetDeadbandLowFps = CONFIG.TargetFps - 1.0
		CONFIG.TargetDeadbandHighFps = CONFIG.TargetFps + 1.5
	end
	local maxSlice = tonumber(data.maxSliceSec or data.MaxSliceSec)
	if maxSlice then
		CONFIG.MaxSliceSec = clamp(maxSlice, 0.0005, 0.015)
		CONFIG.MinSliceSec = min(CONFIG.MinSliceSec, CONFIG.MaxSliceSec)
	end
	local minSlice = tonumber(data.minSliceSec or data.MinSliceSec)
	if minSlice then
		CONFIG.MinSliceSec = clamp(minSlice, 0.0003, CONFIG.MaxSliceSec)
	end
	local minC = tonumber(data.minCores or data.MinCores)
	if minC then
		CONFIG.MinCores = clamp(floor(minC), 1, 4)
	end
	local maxC = tonumber(data.maxCores or data.MaxCores)
	if maxC then
		CONFIG.MaxCores = clamp(floor(maxC), CONFIG.MinCores, 4)
	end
	if type(data.debug) == "boolean" then
		CONFIG.Debug = data.debug
	elseif type(data.Debug) == "boolean" then
		CONFIG.Debug = data.Debug
	end

	debugLog("GitHub config synced -> " .. CONFIG.BridgeUrl .. (changed and " [UPDATED]" or ""))
	return true, changed
end

-- ============================================================================
-- Clock Sync + HMAC-Signed HTTP Helpers (Zero Artificial Delays)
-- ============================================================================
local clockOffset = 0
local lastClockSyncAt = 0
local nonceCounter = 0

local function makeNonce(): string
	nonceCounter = nonceCounter + 1
	return tostring(myRunId)
		.. "_" .. tostring(math.random(100000, 999999))
		.. "_" .. tostring(nonceCounter)
		.. "_" .. tostring(floor(clock() * 1000) % 100000)
end

local function syncBridgeClock(): boolean
	if type(REQ_FUNC) ~= "function" then
		return false
	end
	local ok, res = pcall(REQ_FUNC, {
		Url = CONFIG.BridgeUrl .. "/time",
		Method = "GET",
		Headers = {
			["Accept"] = "application/json",
			["X-Pinggy-No-Screen"] = "true",
		},
	})
	if not ok or type(res) ~= "table" or res.StatusCode ~= 200 or type(res.Body) ~= "string" then
		debugLog("/time unreachable: HTTP " .. tostring(type(res) == "table" and res.StatusCode or "ERR"))
		return false
	end
	local bodyTrim = trimStr(res.Body)
	if bodyTrim == "" or bodyTrim:sub(1, 1) == "<" then
		debugLog("/time returned HTML")
		return false
	end
	local decOk, data = pcall(function()
		return HttpService:JSONDecode(bodyTrim)
	end)
	if decOk and type(data) == "table" and data.ok and type(data.serverTime) == "number" then
		clockOffset = floor(data.serverTime) - floor(os.time())
		lastClockSyncAt = clock()
		return true
	end
	return false
end

local function httpCall(method: string, endpoint: string, bodyTable: any): (boolean, any)
	if type(REQ_FUNC) ~= "function" then
		return false, nil
	end

	local bodyStr = ""
	if bodyTable ~= nil then
		local encOk, enc = pcall(function()
			return HttpService:JSONEncode(bodyTable)
		end)
		if not encOk then
			return false, nil
		end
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
		if bodyStr ~= "" then
			headers["Content-Type"] = "application/json"
		end

		return pcall(REQ_FUNC, {
			Url = CONFIG.BridgeUrl .. endpoint,
			Method = method,
			Headers = headers,
			Body = bodyStr ~= "" and bodyStr or nil,
		})
	end

	local ok, res = sendOnce()
	if not ok or type(res) ~= "table" or type(res.Body) ~= "string" then
		debugLog(endpoint .. " request failed")
		return false, nil
	end

	if res.StatusCode == 401 then
		if syncBridgeClock() then
			ok, res = sendOnce()
			if not ok or type(res) ~= "table" or type(res.Body) ~= "string" then
				return false, nil
			end
		else
			debugLog(endpoint .. " 401 Unauthorized (check BridgeKey)")
			return false, nil
		end
	end

	if res.StatusCode ~= 200 then
		debugLog(endpoint .. " HTTP " .. tostring(res.StatusCode))
		return false, nil
	end

	local bodyTrim = trimStr(res.Body)
	if bodyTrim == "" or bodyTrim:sub(1, 1) == "<" then
		debugLog(endpoint .. " returned HTML instead of JSON")
		return false, nil
	end

	local decOk, data = pcall(function()
		return HttpService:JSONDecode(bodyTrim)
	end)
	if decOk and type(data) == "table" and data.ok then
		return true, data
	end
	debugLog(endpoint .. " JSON error or ok=false")
	return false, nil
end

-- ============================================================================
-- Pure Typed Native YespowerTIDE (Yespower 1.0: N=2048, r=8, pers=NULL) Engine
-- ============================================================================
-- r=1 warm-up Blockmix_pwxform (direct rrotate FASTCALL2K + exact 2-mul 49-bit math)
local function ypBlockmixPwxform10_r1(
	X: buffer,
	offB: number,
	S: buffer,
	offS0: number,
	offS1: number,
	offS2: number,
	wByte: number
): (number, number, number, number)
	local lastOffB = offB + 64
	local p1  = breadu32(X, lastOffB);      local p2  = breadu32(X, lastOffB + 4)
	local p3  = breadu32(X, lastOffB + 8);  local p4  = breadu32(X, lastOffB + 12)
	local p5  = breadu32(X, lastOffB + 16); local p6  = breadu32(X, lastOffB + 20)
	local p7  = breadu32(X, lastOffB + 24); local p8  = breadu32(X, lastOffB + 28)
	local p9  = breadu32(X, lastOffB + 32); local p10 = breadu32(X, lastOffB + 36)
	local p11 = breadu32(X, lastOffB + 40); local p12 = breadu32(X, lastOffB + 44)
	local p13 = breadu32(X, lastOffB + 48); local p14 = breadu32(X, lastOffB + 52)
	local p15 = breadu32(X, lastOffB + 56); local p16 = breadu32(X, lastOffB + 60)

	for blk = 0, 1 do
		local bo = offB + blk * 64
		p1  = bxor(p1,  breadu32(X, bo));      p2  = bxor(p2,  breadu32(X, bo + 4))
		p3  = bxor(p3,  breadu32(X, bo + 8));  p4  = bxor(p4,  breadu32(X, bo + 12))
		p5  = bxor(p5,  breadu32(X, bo + 16)); p6  = bxor(p6,  breadu32(X, bo + 20))
		p7  = bxor(p7,  breadu32(X, bo + 24)); p8  = bxor(p8,  breadu32(X, bo + 28))
		p9  = bxor(p9,  breadu32(X, bo + 32)); p10 = bxor(p10, breadu32(X, bo + 36))
		p11 = bxor(p11, breadu32(X, bo + 40)); p12 = bxor(p12, breadu32(X, bo + 44))
		p13 = bxor(p13, breadu32(X, bo + 48)); p14 = bxor(p14, breadu32(X, bo + 52))
		p15 = bxor(p15, breadu32(X, bo + 56)); p16 = bxor(p16, breadu32(X, bo + 60))

		local s0b, s1b, xh0, xh1, q0, q1, mhi, t, c, wOff

		for roundIdx = 0, 2 do
			s0b = offS0 + band(p1, MASK_15B); s1b = offS1 + band(p2, MASK_15B)
			xh0 = band(p2, MASK_16); xh1 = rshift(p2, 16)
			q0 = p1 * xh0; q1 = p1 * xh1; mhi = floor(q1 * INV_2E16)
			t = q0 + (q1 - mhi * TWO_16) * TWO_16 + breadu32(S, s0b); c = floor(t * INV_2E32)
			p1 = bxor(t - c * TWO_32, breadu32(S, s1b))
			p2 = bxor(band(mhi + c + breadu32(S, s0b + 4), MASK_32), breadu32(S, s1b + 4))

			xh0 = band(p4, MASK_16); xh1 = rshift(p4, 16)
			q0 = p3 * xh0; q1 = p3 * xh1; mhi = floor(q1 * INV_2E16)
			t = q0 + (q1 - mhi * TWO_16) * TWO_16 + breadu32(S, s0b + 8); c = floor(t * INV_2E32)
			p3 = bxor(t - c * TWO_32, breadu32(S, s1b + 8))
			p4 = bxor(band(mhi + c + breadu32(S, s0b + 12), MASK_32), breadu32(S, s1b + 12))
			wOff = offS0 + wByte
			bwriteu32(S, wOff, p1); bwriteu32(S, wOff + 4, p2); bwriteu32(S, wOff + 8, p3); bwriteu32(S, wOff + 12, p4)

			s0b = offS0 + band(p5, MASK_15B); s1b = offS1 + band(p6, MASK_15B)
			xh0 = band(p6, MASK_16); xh1 = rshift(p6, 16)
			q0 = p5 * xh0; q1 = p5 * xh1; mhi = floor(q1 * INV_2E16)
			t = q0 + (q1 - mhi * TWO_16) * TWO_16 + breadu32(S, s0b); c = floor(t * INV_2E32)
			p5 = bxor(t - c * TWO_32, breadu32(S, s1b))
			p6 = bxor(band(mhi + c + breadu32(S, s0b + 4), MASK_32), breadu32(S, s1b + 4))

			xh0 = band(p8, MASK_16); xh1 = rshift(p8, 16)
			q0 = p7 * xh0; q1 = p7 * xh1; mhi = floor(q1 * INV_2E16)
			t = q0 + (q1 - mhi * TWO_16) * TWO_16 + breadu32(S, s0b + 8); c = floor(t * INV_2E32)
			p7 = bxor(t - c * TWO_32, breadu32(S, s1b + 8))
			p8 = bxor(band(mhi + c + breadu32(S, s0b + 12), MASK_32), breadu32(S, s1b + 12))
			wOff = offS1 + wByte
			bwriteu32(S, wOff, p5); bwriteu32(S, wOff + 4, p6); bwriteu32(S, wOff + 8, p7); bwriteu32(S, wOff + 12, p8)
			wByte = wByte + 16

			s0b = offS0 + band(p9, MASK_15B); s1b = offS1 + band(p10, MASK_15B)
			xh0 = band(p10, MASK_16); xh1 = rshift(p10, 16)
			q0 = p9 * xh0; q1 = p9 * xh1; mhi = floor(q1 * INV_2E16)
			t = q0 + (q1 - mhi * TWO_16) * TWO_16 + breadu32(S, s0b); c = floor(t * INV_2E32)
			p9 = bxor(t - c * TWO_32, breadu32(S, s1b))
			p10 = bxor(band(mhi + c + breadu32(S, s0b + 4), MASK_32), breadu32(S, s1b + 4))

			xh0 = band(p12, MASK_16); xh1 = rshift(p12, 16)
			q0 = p11 * xh0; q1 = p11 * xh1; mhi = floor(q1 * INV_2E16)
			t = q0 + (q1 - mhi * TWO_16) * TWO_16 + breadu32(S, s0b + 8); c = floor(t * INV_2E32)
			p11 = bxor(t - c * TWO_32, breadu32(S, s1b + 8))
			p12 = bxor(band(mhi + c + breadu32(S, s0b + 12), MASK_32), breadu32(S, s1b + 12))
			if roundIdx == 0 then
				wOff = offS0 + wByte
				bwriteu32(S, wOff, p9); bwriteu32(S, wOff + 4, p10); bwriteu32(S, wOff + 8, p11); bwriteu32(S, wOff + 12, p12)
			end

			s0b = offS0 + band(p13, MASK_15B); s1b = offS1 + band(p14, MASK_15B)
			xh0 = band(p14, MASK_16); xh1 = rshift(p14, 16)
			q0 = p13 * xh0; q1 = p13 * xh1; mhi = floor(q1 * INV_2E16)
			t = q0 + (q1 - mhi * TWO_16) * TWO_16 + breadu32(S, s0b); c = floor(t * INV_2E32)
			p13 = bxor(t - c * TWO_32, breadu32(S, s1b))
			p14 = bxor(band(mhi + c + breadu32(S, s0b + 4), MASK_32), breadu32(S, s1b + 4))

			xh0 = band(p16, MASK_16); xh1 = rshift(p16, 16)
			q0 = p15 * xh0; q1 = p15 * xh1; mhi = floor(q1 * INV_2E16)
			t = q0 + (q1 - mhi * TWO_16) * TWO_16 + breadu32(S, s0b + 8); c = floor(t * INV_2E32)
			p15 = bxor(t - c * TWO_32, breadu32(S, s1b + 8))
			p16 = bxor(band(mhi + c + breadu32(S, s0b + 12), MASK_32), breadu32(S, s1b + 12))
			if roundIdx == 0 then
				wOff = offS1 + wByte
				bwriteu32(S, wOff, p13); bwriteu32(S, wOff + 4, p14); bwriteu32(S, wOff + 8, p15); bwriteu32(S, wOff + 12, p16)
				wByte = wByte + 16
			end
		end

		offS0, offS1, offS2 = offS2, offS0, offS1
		wByte = band(wByte, S_MASK)

		if blk == 0 then
			bwriteu32(X, bo,      p1);  bwriteu32(X, bo + 4,  p2)
			bwriteu32(X, bo + 8,  p3);  bwriteu32(X, bo + 12, p4)
			bwriteu32(X, bo + 16, p5);  bwriteu32(X, bo + 20, p6)
			bwriteu32(X, bo + 24, p7);  bwriteu32(X, bo + 28, p8)
			bwriteu32(X, bo + 32, p9);  bwriteu32(X, bo + 36, p10)
			bwriteu32(X, bo + 40, p11); bwriteu32(X, bo + 44, p12)
			bwriteu32(X, bo + 48, p13); bwriteu32(X, bo + 52, p14)
			bwriteu32(X, bo + 56, p15); bwriteu32(X, bo + 60, p16)
		end
	end

	local x0, x1, x2, x3   = p1,  p14, p11, p8
	local x4, x5, x6, x7   = p5,  p2,  p15, p12
	local x8, x9, x10, x11 = p9,  p6,  p3,  p16
	local x12, x13, x14, x15 = p13, p10, p7, p4

	x4  = bxor(x4,  rrotate(x0  + x12, 25)); x8  = bxor(x8,  rrotate(x4  + x0,  23))
	x12 = bxor(x12, rrotate(x8  + x4,  19)); x0  = bxor(x0,  rrotate(x12 + x8,  14))
	x9  = bxor(x9,  rrotate(x5  + x1,  25)); x13 = bxor(x13, rrotate(x9  + x5,  23))
	x1  = bxor(x1,  rrotate(x13 + x9,  19)); x5  = bxor(x5,  rrotate(x1  + x13, 14))
	x14 = bxor(x14, rrotate(x10 + x6,  25)); x2  = bxor(x2,  rrotate(x14 + x10, 23))
	x6  = bxor(x6,  rrotate(x2  + x14, 19)); x10 = bxor(x10, rrotate(x6  + x2,  14))
	x3  = bxor(x3,  rrotate(x15 + x11, 25)); x7  = bxor(x7,  rrotate(x3  + x15, 23))
	x11 = bxor(x11, rrotate(x7  + x3,  19)); x15 = bxor(x15, rrotate(x11 + x7,  14))

	x1  = bxor(x1,  rrotate(x0  + x3,  25)); x2  = bxor(x2,  rrotate(x1  + x0,  23))
	x3  = bxor(x3,  rrotate(x2  + x1,  19)); x0  = bxor(x0,  rrotate(x3  + x2,  14))
	x6  = bxor(x6,  rrotate(x5  + x4,  25)); x7  = bxor(x7,  rrotate(x6  + x5,  23))
	x4  = bxor(x4,  rrotate(x7  + x6,  19)); x5  = bxor(x5,  rrotate(x4  + x7,  14))
	x11 = bxor(x11, rrotate(x10 + x9,  25)); x8  = bxor(x8,  rrotate(x11 + x10, 23))
	x9  = bxor(x9,  rrotate(x8  + x11, 19)); x10 = bxor(x10, rrotate(x9  + x8,  14))
	x12 = bxor(x12, rrotate(x15 + x14, 25)); x13 = bxor(x13, rrotate(x12 + x15, 23))
	x14 = bxor(x14, rrotate(x13 + x12, 19)); x15 = bxor(x15, rrotate(x14 + x13, 14))

	bwriteu32(X, lastOffB,      band(p1  + x0,  MASK_32)); bwriteu32(X, lastOffB + 4,  band(p2  + x5,  MASK_32))
	bwriteu32(X, lastOffB + 8,  band(p3  + x10, MASK_32)); bwriteu32(X, lastOffB + 12, band(p4  + x15, MASK_32))
	bwriteu32(X, lastOffB + 16, band(p5  + x4,  MASK_32)); bwriteu32(X, lastOffB + 20, band(p6  + x9,  MASK_32))
	bwriteu32(X, lastOffB + 24, band(p7  + x14, MASK_32)); bwriteu32(X, lastOffB + 28, band(p8  + x3,  MASK_32))
	bwriteu32(X, lastOffB + 32, band(p9  + x8,  MASK_32)); bwriteu32(X, lastOffB + 36, band(p10 + x13, MASK_32))
	bwriteu32(X, lastOffB + 40, band(p11 + x2,  MASK_32)); bwriteu32(X, lastOffB + 44, band(p12 + x7,  MASK_32))
	bwriteu32(X, lastOffB + 48, band(p13 + x12, MASK_32)); bwriteu32(X, lastOffB + 52, band(p14 + x1,  MASK_32))
	bwriteu32(X, lastOffB + 56, band(p15 + x6,  MASK_32)); bwriteu32(X, lastOffB + 60, band(p16 + x11, MASK_32))

	return offS0, offS1, offS2, wByte
end

-- Specialized r=8 Blockmix_pwxform for Phases 3 & 4 (direct rrotate FASTCALL2K + exact 2-mul 49-bit math)
local function ypBlockmixPwxform10_r8(
	X: buffer,
	S: buffer,
	offS0: number,
	offS1: number,
	offS2: number,
	wByte: number
): (number, number, number, number)
	local p1  = breadu32(X, 960);  local p2  = breadu32(X, 964)
	local p3  = breadu32(X, 968);  local p4  = breadu32(X, 972)
	local p5  = breadu32(X, 976);  local p6  = breadu32(X, 980)
	local p7  = breadu32(X, 984);  local p8  = breadu32(X, 988)
	local p9  = breadu32(X, 992);  local p10 = breadu32(X, 996)
	local p11 = breadu32(X, 1000); local p12 = breadu32(X, 1004)
	local p13 = breadu32(X, 1008); local p14 = breadu32(X, 1012)
	local p15 = breadu32(X, 1016); local p16 = breadu32(X, 1020)

	for blk = 0, 15 do
		local bo = blk * 64
		p1  = bxor(p1,  breadu32(X, bo));      p2  = bxor(p2,  breadu32(X, bo + 4))
		p3  = bxor(p3,  breadu32(X, bo + 8));  p4  = bxor(p4,  breadu32(X, bo + 12))
		p5  = bxor(p5,  breadu32(X, bo + 16)); p6  = bxor(p6,  breadu32(X, bo + 20))
		p7  = bxor(p7,  breadu32(X, bo + 24)); p8  = bxor(p8,  breadu32(X, bo + 28))
		p9  = bxor(p9,  breadu32(X, bo + 32)); p10 = bxor(p10, breadu32(X, bo + 36))
		p11 = bxor(p11, breadu32(X, bo + 40)); p12 = bxor(p12, breadu32(X, bo + 44))
		p13 = bxor(p13, breadu32(X, bo + 48)); p14 = bxor(p14, breadu32(X, bo + 52))
		p15 = bxor(p15, breadu32(X, bo + 56)); p16 = bxor(p16, breadu32(X, bo + 60))

		local s0b, s1b, xh0, xh1, q0, q1, mhi, t, c, wOff

		-- Round 0: all 4 lanes update S0/S1
		s0b = offS0 + band(p1, MASK_15B); s1b = offS1 + band(p2, MASK_15B)
		xh0 = band(p2, MASK_16); xh1 = rshift(p2, 16)
		q0 = p1 * xh0; q1 = p1 * xh1; mhi = floor(q1 * INV_2E16)
		t = q0 + (q1 - mhi * TWO_16) * TWO_16 + breadu32(S, s0b); c = floor(t * INV_2E32)
		p1 = bxor(t - c * TWO_32, breadu32(S, s1b))
		p2 = bxor(band(mhi + c + breadu32(S, s0b + 4), MASK_32), breadu32(S, s1b + 4))

		xh0 = band(p4, MASK_16); xh1 = rshift(p4, 16)
		q0 = p3 * xh0; q1 = p3 * xh1; mhi = floor(q1 * INV_2E16)
		t = q0 + (q1 - mhi * TWO_16) * TWO_16 + breadu32(S, s0b + 8); c = floor(t * INV_2E32)
		p3 = bxor(t - c * TWO_32, breadu32(S, s1b + 8))
		p4 = bxor(band(mhi + c + breadu32(S, s0b + 12), MASK_32), breadu32(S, s1b + 12))
		wOff = offS0 + wByte
		bwriteu32(S, wOff, p1); bwriteu32(S, wOff + 4, p2); bwriteu32(S, wOff + 8, p3); bwriteu32(S, wOff + 12, p4)

		s0b = offS0 + band(p5, MASK_15B); s1b = offS1 + band(p6, MASK_15B)
		xh0 = band(p6, MASK_16); xh1 = rshift(p6, 16)
		q0 = p5 * xh0; q1 = p5 * xh1; mhi = floor(q1 * INV_2E16)
		t = q0 + (q1 - mhi * TWO_16) * TWO_16 + breadu32(S, s0b); c = floor(t * INV_2E32)
		p5 = bxor(t - c * TWO_32, breadu32(S, s1b))
		p6 = bxor(band(mhi + c + breadu32(S, s0b + 4), MASK_32), breadu32(S, s1b + 4))

		xh0 = band(p8, MASK_16); xh1 = rshift(p8, 16)
		q0 = p7 * xh0; q1 = p7 * xh1; mhi = floor(q1 * INV_2E16)
		t = q0 + (q1 - mhi * TWO_16) * TWO_16 + breadu32(S, s0b + 8); c = floor(t * INV_2E32)
		p7 = bxor(t - c * TWO_32, breadu32(S, s1b + 8))
		p8 = bxor(band(mhi + c + breadu32(S, s0b + 12), MASK_32), breadu32(S, s1b + 12))
		wOff = offS1 + wByte
		bwriteu32(S, wOff, p5); bwriteu32(S, wOff + 4, p6); bwriteu32(S, wOff + 8, p7); bwriteu32(S, wOff + 12, p8)
		wByte = wByte + 16

		s0b = offS0 + band(p9, MASK_15B); s1b = offS1 + band(p10, MASK_15B)
		xh0 = band(p10, MASK_16); xh1 = rshift(p10, 16)
		q0 = p9 * xh0; q1 = p9 * xh1; mhi = floor(q1 * INV_2E16)
		t = q0 + (q1 - mhi * TWO_16) * TWO_16 + breadu32(S, s0b); c = floor(t * INV_2E32)
		p9 = bxor(t - c * TWO_32, breadu32(S, s1b))
		p10 = bxor(band(mhi + c + breadu32(S, s0b + 4), MASK_32), breadu32(S, s1b + 4))

		xh0 = band(p12, MASK_16); xh1 = rshift(p12, 16)
		q0 = p11 * xh0; q1 = p11 * xh1; mhi = floor(q1 * INV_2E16)
		t = q0 + (q1 - mhi * TWO_16) * TWO_16 + breadu32(S, s0b + 8); c = floor(t * INV_2E32)
		p11 = bxor(t - c * TWO_32, breadu32(S, s1b + 8))
		p12 = bxor(band(mhi + c + breadu32(S, s0b + 12), MASK_32), breadu32(S, s1b + 12))
		wOff = offS0 + wByte
		bwriteu32(S, wOff, p9); bwriteu32(S, wOff + 4, p10); bwriteu32(S, wOff + 8, p11); bwriteu32(S, wOff + 12, p12)

		s0b = offS0 + band(p13, MASK_15B); s1b = offS1 + band(p14, MASK_15B)
		xh0 = band(p14, MASK_16); xh1 = rshift(p14, 16)
		q0 = p13 * xh0; q1 = p13 * xh1; mhi = floor(q1 * INV_2E16)
		t = q0 + (q1 - mhi * TWO_16) * TWO_16 + breadu32(S, s0b); c = floor(t * INV_2E32)
		p13 = bxor(t - c * TWO_32, breadu32(S, s1b))
		p14 = bxor(band(mhi + c + breadu32(S, s0b + 4), MASK_32), breadu32(S, s1b + 4))

		xh0 = band(p16, MASK_16); xh1 = rshift(p16, 16)
		q0 = p15 * xh0; q1 = p15 * xh1; mhi = floor(q1 * INV_2E16)
		t = q0 + (q1 - mhi * TWO_16) * TWO_16 + breadu32(S, s0b + 8); c = floor(t * INV_2E32)
		p15 = bxor(t - c * TWO_32, breadu32(S, s1b + 8))
		p16 = bxor(band(mhi + c + breadu32(S, s0b + 12), MASK_32), breadu32(S, s1b + 12))
		wOff = offS1 + wByte
		bwriteu32(S, wOff, p13); bwriteu32(S, wOff + 4, p14); bwriteu32(S, wOff + 8, p15); bwriteu32(S, wOff + 12, p16)
		wByte = wByte + 16

		-- Rounds 1 and 2: only lanes 0 & 1 update S0/S1 (keeps constant pool < 256 on ARM64)
		for _ = 1, 2 do
			s0b = offS0 + band(p1, MASK_15B); s1b = offS1 + band(p2, MASK_15B)
			xh0 = band(p2, MASK_16); xh1 = rshift(p2, 16)
			q0 = p1 * xh0; q1 = p1 * xh1; mhi = floor(q1 * INV_2E16)
			t = q0 + (q1 - mhi * TWO_16) * TWO_16 + breadu32(S, s0b); c = floor(t * INV_2E32)
			p1 = bxor(t - c * TWO_32, breadu32(S, s1b))
			p2 = bxor(band(mhi + c + breadu32(S, s0b + 4), MASK_32), breadu32(S, s1b + 4))

			xh0 = band(p4, MASK_16); xh1 = rshift(p4, 16)
			q0 = p3 * xh0; q1 = p3 * xh1; mhi = floor(q1 * INV_2E16)
			t = q0 + (q1 - mhi * TWO_16) * TWO_16 + breadu32(S, s0b + 8); c = floor(t * INV_2E32)
			p3 = bxor(t - c * TWO_32, breadu32(S, s1b + 8))
			p4 = bxor(band(mhi + c + breadu32(S, s0b + 12), MASK_32), breadu32(S, s1b + 12))
			wOff = offS0 + wByte
			bwriteu32(S, wOff, p1); bwriteu32(S, wOff + 4, p2); bwriteu32(S, wOff + 8, p3); bwriteu32(S, wOff + 12, p4)

			s0b = offS0 + band(p5, MASK_15B); s1b = offS1 + band(p6, MASK_15B)
			xh0 = band(p6, MASK_16); xh1 = rshift(p6, 16)
			q0 = p5 * xh0; q1 = p5 * xh1; mhi = floor(q1 * INV_2E16)
			t = q0 + (q1 - mhi * TWO_16) * TWO_16 + breadu32(S, s0b); c = floor(t * INV_2E32)
			p5 = bxor(t - c * TWO_32, breadu32(S, s1b))
			p6 = bxor(band(mhi + c + breadu32(S, s0b + 4), MASK_32), breadu32(S, s1b + 4))

			xh0 = band(p8, MASK_16); xh1 = rshift(p8, 16)
			q0 = p7 * xh0; q1 = p7 * xh1; mhi = floor(q1 * INV_2E16)
			t = q0 + (q1 - mhi * TWO_16) * TWO_16 + breadu32(S, s0b + 8); c = floor(t * INV_2E32)
			p7 = bxor(t - c * TWO_32, breadu32(S, s1b + 8))
			p8 = bxor(band(mhi + c + breadu32(S, s0b + 12), MASK_32), breadu32(S, s1b + 12))
			wOff = offS1 + wByte
			bwriteu32(S, wOff, p5); bwriteu32(S, wOff + 4, p6); bwriteu32(S, wOff + 8, p7); bwriteu32(S, wOff + 12, p8)
			wByte = wByte + 16

			s0b = offS0 + band(p9, MASK_15B); s1b = offS1 + band(p10, MASK_15B)
			xh0 = band(p10, MASK_16); xh1 = rshift(p10, 16)
			q0 = p9 * xh0; q1 = p9 * xh1; mhi = floor(q1 * INV_2E16)
			t = q0 + (q1 - mhi * TWO_16) * TWO_16 + breadu32(S, s0b); c = floor(t * INV_2E32)
			p9 = bxor(t - c * TWO_32, breadu32(S, s1b))
			p10 = bxor(band(mhi + c + breadu32(S, s0b + 4), MASK_32), breadu32(S, s1b + 4))

			xh0 = band(p12, MASK_16); xh1 = rshift(p12, 16)
			q0 = p11 * xh0; q1 = p11 * xh1; mhi = floor(q1 * INV_2E16)
			t = q0 + (q1 - mhi * TWO_16) * TWO_16 + breadu32(S, s0b + 8); c = floor(t * INV_2E32)
			p11 = bxor(t - c * TWO_32, breadu32(S, s1b + 8))
			p12 = bxor(band(mhi + c + breadu32(S, s0b + 12), MASK_32), breadu32(S, s1b + 12))

			s0b = offS0 + band(p13, MASK_15B); s1b = offS1 + band(p14, MASK_15B)
			xh0 = band(p14, MASK_16); xh1 = rshift(p14, 16)
			q0 = p13 * xh0; q1 = p13 * xh1; mhi = floor(q1 * INV_2E16)
			t = q0 + (q1 - mhi * TWO_16) * TWO_16 + breadu32(S, s0b); c = floor(t * INV_2E32)
			p13 = bxor(t - c * TWO_32, breadu32(S, s1b))
			p14 = bxor(band(mhi + c + breadu32(S, s0b + 4), MASK_32), breadu32(S, s1b + 4))

			xh0 = band(p16, MASK_16); xh1 = rshift(p16, 16)
			q0 = p15 * xh0; q1 = p15 * xh1; mhi = floor(q1 * INV_2E16)
			t = q0 + (q1 - mhi * TWO_16) * TWO_16 + breadu32(S, s0b + 8); c = floor(t * INV_2E32)
			p15 = bxor(t - c * TWO_32, breadu32(S, s1b + 8))
			p16 = bxor(band(mhi + c + breadu32(S, s0b + 12), MASK_32), breadu32(S, s1b + 12))
		end

		offS0, offS1, offS2 = offS2, offS0, offS1
		wByte = band(wByte, S_MASK)

		if blk < 15 then
			bwriteu32(X, bo,      p1);  bwriteu32(X, bo + 4,  p2)
			bwriteu32(X, bo + 8,  p3);  bwriteu32(X, bo + 12, p4)
			bwriteu32(X, bo + 16, p5);  bwriteu32(X, bo + 20, p6)
			bwriteu32(X, bo + 24, p7);  bwriteu32(X, bo + 28, p8)
			bwriteu32(X, bo + 32, p9);  bwriteu32(X, bo + 36, p10)
			bwriteu32(X, bo + 40, p11); bwriteu32(X, bo + 44, p12)
			bwriteu32(X, bo + 48, p13); bwriteu32(X, bo + 52, p14)
			bwriteu32(X, bo + 56, p15); bwriteu32(X, bo + 60, p16)
		end
	end

	-- Inline Salsa20/2 on final block p1..p16 (direct rrotate 25/23/19/14)
	local x0, x1, x2, x3   = p1,  p14, p11, p8
	local x4, x5, x6, x7   = p5,  p2,  p15, p12
	local x8, x9, x10, x11 = p9,  p6,  p3,  p16
	local x12, x13, x14, x15 = p13, p10, p7, p4

	x4  = bxor(x4,  rrotate(x0  + x12, 25)); x8  = bxor(x8,  rrotate(x4  + x0,  23))
	x12 = bxor(x12, rrotate(x8  + x4,  19)); x0  = bxor(x0,  rrotate(x12 + x8,  14))
	x9  = bxor(x9,  rrotate(x5  + x1,  25)); x13 = bxor(x13, rrotate(x9  + x5,  23))
	x1  = bxor(x1,  rrotate(x13 + x9,  19)); x5  = bxor(x5,  rrotate(x1  + x13, 14))
	x14 = bxor(x14, rrotate(x10 + x6,  25)); x2  = bxor(x2,  rrotate(x14 + x10, 23))
	x6  = bxor(x6,  rrotate(x2  + x14, 19)); x10 = bxor(x10, rrotate(x6  + x2,  14))
	x3  = bxor(x3,  rrotate(x15 + x11, 25)); x7  = bxor(x7,  rrotate(x3  + x15, 23))
	x11 = bxor(x11, rrotate(x7  + x3,  19)); x15 = bxor(x15, rrotate(x11 + x7,  14))

	x1  = bxor(x1,  rrotate(x0  + x3,  25)); x2  = bxor(x2,  rrotate(x1  + x0,  23))
	x3  = bxor(x3,  rrotate(x2  + x1,  19)); x0  = bxor(x0,  rrotate(x3  + x2,  14))
	x6  = bxor(x6,  rrotate(x5  + x4,  25)); x7  = bxor(x7,  rrotate(x6  + x5,  23))
	x4  = bxor(x4,  rrotate(x7  + x6,  19)); x5  = bxor(x5,  rrotate(x4  + x7,  14))
	x11 = bxor(x11, rrotate(x10 + x9,  25)); x8  = bxor(x8,  rrotate(x11 + x10, 23))
	x9  = bxor(x9,  rrotate(x8  + x11, 19)); x10 = bxor(x10, rrotate(x9  + x8,  14))
	x12 = bxor(x12, rrotate(x15 + x14, 25)); x13 = bxor(x13, rrotate(x12 + x15, 23))
	x14 = bxor(x14, rrotate(x13 + x12, 19)); x15 = bxor(x15, rrotate(x14 + x13, 14))

	bwriteu32(X, 960,  band(p1  + x0,  MASK_32)); bwriteu32(X, 964,  band(p2  + x5,  MASK_32))
	bwriteu32(X, 968,  band(p3  + x10, MASK_32)); bwriteu32(X, 972,  band(p4  + x15, MASK_32))
	bwriteu32(X, 976,  band(p5  + x4,  MASK_32)); bwriteu32(X, 980,  band(p6  + x9,  MASK_32))
	bwriteu32(X, 984,  band(p7  + x14, MASK_32)); bwriteu32(X, 988,  band(p8  + x3,  MASK_32))
	bwriteu32(X, 992,  band(p9  + x8,  MASK_32)); bwriteu32(X, 996,  band(p10 + x13, MASK_32))
	bwriteu32(X, 1000, band(p11 + x2,  MASK_32)); bwriteu32(X, 1004, band(p12 + x7,  MASK_32))
	bwriteu32(X, 1008, band(p13 + x12, MASK_32)); bwriteu32(X, 1012, band(p14 + x1,  MASK_32))
	bwriteu32(X, 1016, band(p15 + x6,  MASK_32)); bwriteu32(X, 1020, band(p16 + x11, MASK_32))

	return offS0, offS1, offS2, wByte
end

-- Phase 2 runner with inlined Salsa20/2 + direct rrotate + cached base offset
local function runPhase2Slice(
	S: buffer,
	X1: buffer,
	ypStep: number,
	stepEnd: number,
	pow2: number,
	mask: number
): (number, number)
	for step = ypStep, stepEnd do
		while (pow2 * 2) <= step do
			pow2 = pow2 * 2
			mask = pow2 - 1
		end
		bcopy(S, step * 128, X1, 0, 128)
		if step > 1 then
			local jb = (band(breadu32(X1, 64), mask) + (step - pow2)) * 128
			for m = 0, 96, 32 do
				local sOff = jb + m
				bwriteu32(X1, m,      bxor(breadu32(X1, m),      breadu32(S, sOff)))
				bwriteu32(X1, m + 4,  bxor(breadu32(X1, m + 4),  breadu32(S, sOff + 4)))
				bwriteu32(X1, m + 8,  bxor(breadu32(X1, m + 8),  breadu32(S, sOff + 8)))
				bwriteu32(X1, m + 12, bxor(breadu32(X1, m + 12), breadu32(S, sOff + 12)))
				bwriteu32(X1, m + 16, bxor(breadu32(X1, m + 16), breadu32(S, sOff + 16)))
				bwriteu32(X1, m + 20, bxor(breadu32(X1, m + 20), breadu32(S, sOff + 20)))
				bwriteu32(X1, m + 24, bxor(breadu32(X1, m + 24), breadu32(S, sOff + 24)))
				bwriteu32(X1, m + 28, bxor(breadu32(X1, m + 28), breadu32(S, sOff + 28)))
			end
		end

		local t1  = breadu32(X1, 64);  local t2  = breadu32(X1, 68);  local t3  = breadu32(X1, 72);  local t4  = breadu32(X1, 76)
		local t5  = breadu32(X1, 80);  local t6  = breadu32(X1, 84);  local t7  = breadu32(X1, 88);  local t8  = breadu32(X1, 92)
		local t9  = breadu32(X1, 96);  local t10 = breadu32(X1, 100); local t11 = breadu32(X1, 104); local t12 = breadu32(X1, 108)
		local t13 = breadu32(X1, 112); local t14 = breadu32(X1, 116); local t15 = breadu32(X1, 120); local t16 = breadu32(X1, 124)

		for blk = 0, 1 do
			local bo = blk * 64
			t1  = bxor(t1,  breadu32(X1, bo));      t2  = bxor(t2,  breadu32(X1, bo + 4))
			t3  = bxor(t3,  breadu32(X1, bo + 8));  t4  = bxor(t4,  breadu32(X1, bo + 12))
			t5  = bxor(t5,  breadu32(X1, bo + 16)); t6  = bxor(t6,  breadu32(X1, bo + 20))
			t7  = bxor(t7,  breadu32(X1, bo + 24)); t8  = bxor(t8,  breadu32(X1, bo + 28))
			t9  = bxor(t9,  breadu32(X1, bo + 32)); t10 = bxor(t10, breadu32(X1, bo + 36))
			t11 = bxor(t11, breadu32(X1, bo + 40)); t12 = bxor(t12, breadu32(X1, bo + 44))
			t13 = bxor(t13, breadu32(X1, bo + 48)); t14 = bxor(t14, breadu32(X1, bo + 52))
			t15 = bxor(t15, breadu32(X1, bo + 56)); t16 = bxor(t16, breadu32(X1, bo + 60))

			local x0, x1, x2, x3   = t1,  t14, t11, t8
			local x4, x5, x6, x7   = t5,  t2,  t15, t12
			local x8, x9, x10, x11 = t9,  t6,  t3,  t16
			local x12, x13, x14, x15 = t13, t10, t7, t4

			x4  = bxor(x4,  rrotate(x0  + x12, 25)); x8  = bxor(x8,  rrotate(x4  + x0,  23))
			x12 = bxor(x12, rrotate(x8  + x4,  19)); x0  = bxor(x0,  rrotate(x12 + x8,  14))
			x9  = bxor(x9,  rrotate(x5  + x1,  25)); x13 = bxor(x13, rrotate(x9  + x5,  23))
			x1  = bxor(x1,  rrotate(x13 + x9,  19)); x5  = bxor(x5,  rrotate(x1  + x13, 14))
			x14 = bxor(x14, rrotate(x10 + x6,  25)); x2  = bxor(x2,  rrotate(x14 + x10, 23))
			x6  = bxor(x6,  rrotate(x2  + x14, 19)); x10 = bxor(x10, rrotate(x6  + x2,  14))
			x3  = bxor(x3,  rrotate(x15 + x11, 25)); x7  = bxor(x7,  rrotate(x3  + x15, 23))
			x11 = bxor(x11, rrotate(x7  + x3,  19)); x15 = bxor(x15, rrotate(x11 + x7,  14))

			x1  = bxor(x1,  rrotate(x0  + x3,  25)); x2  = bxor(x2,  rrotate(x1  + x0,  23))
			x3  = bxor(x3,  rrotate(x2  + x1,  19)); x0  = bxor(x0,  rrotate(x3  + x2,  14))
			x6  = bxor(x6,  rrotate(x5  + x4,  25)); x7  = bxor(x7,  rrotate(x6  + x5,  23))
			x4  = bxor(x4,  rrotate(x7  + x6,  19)); x5  = bxor(x5,  rrotate(x4  + x7,  14))
			x11 = bxor(x11, rrotate(x10 + x9,  25)); x8  = bxor(x8,  rrotate(x11 + x10, 23))
			x9  = bxor(x9,  rrotate(x8  + x11, 19)); x10 = bxor(x10, rrotate(x9  + x8,  14))
			x12 = bxor(x12, rrotate(x15 + x14, 25)); x13 = bxor(x13, rrotate(x12 + x15, 23))
			x14 = bxor(x14, rrotate(x13 + x12, 19)); x15 = bxor(x15, rrotate(x14 + x13, 14))

			t1  = band(t1  + x0,  MASK_32); t2  = band(t2  + x5,  MASK_32)
			t3  = band(t3  + x10, MASK_32); t4  = band(t4  + x15, MASK_32)
			t5  = band(t5  + x4,  MASK_32); t6  = band(t6  + x9,  MASK_32)
			t7  = band(t7  + x14, MASK_32); t8  = band(t8  + x3,  MASK_32)
			t9  = band(t9  + x8,  MASK_32); t10 = band(t10 + x13, MASK_32)
			t11 = band(t11 + x2,  MASK_32); t12 = band(t12 + x7,  MASK_32)
			t13 = band(t13 + x12, MASK_32); t14 = band(t14 + x1,  MASK_32)
			t15 = band(t15 + x6,  MASK_32); t16 = band(t16 + x11, MASK_32)

			bwriteu32(X1, bo,      t1);  bwriteu32(X1, bo + 4,  t2)
			bwriteu32(X1, bo + 8,  t3);  bwriteu32(X1, bo + 12, t4)
			bwriteu32(X1, bo + 16, t5);  bwriteu32(X1, bo + 20, t6)
			bwriteu32(X1, bo + 24, t7);  bwriteu32(X1, bo + 28, t8)
			bwriteu32(X1, bo + 32, t9);  bwriteu32(X1, bo + 36, t10)
			bwriteu32(X1, bo + 40, t11); bwriteu32(X1, bo + 44, t12)
			bwriteu32(X1, bo + 48, t13); bwriteu32(X1, bo + 52, t14)
			bwriteu32(X1, bo + 56, t15); bwriteu32(X1, bo + 60, t16)
		end
	end
	return pow2, mask
end

local function runPhase3Slice(
	V: buffer,
	X: buffer,
	S: buffer,
	ypStep: number,
	stepEnd: number,
	pow2: number,
	mask: number,
	offS0: number,
	offS1: number,
	offS2: number,
	wByte: number
): (number, number, number, number, number, number)
	for step = ypStep, stepEnd do
		while (pow2 * 2) <= step do
			pow2 = pow2 * 2
			mask = pow2 - 1
		end
		bcopy(V, step * 1024, X, 0, 1024)
		if step > 1 then
			local jbase = (band(breadu32(X, 960), mask) + (step - pow2)) * 1024
			for m = 0, 992, 32 do
				local vb = jbase + m
				bwriteu32(X, m,      bxor(breadu32(X, m),      breadu32(V, vb)))
				bwriteu32(X, m + 4,  bxor(breadu32(X, m + 4),  breadu32(V, vb + 4)))
				bwriteu32(X, m + 8,  bxor(breadu32(X, m + 8),  breadu32(V, vb + 8)))
				bwriteu32(X, m + 12, bxor(breadu32(X, m + 12), breadu32(V, vb + 12)))
				bwriteu32(X, m + 16, bxor(breadu32(X, m + 16), breadu32(V, vb + 16)))
				bwriteu32(X, m + 20, bxor(breadu32(X, m + 20), breadu32(V, vb + 20)))
				bwriteu32(X, m + 24, bxor(breadu32(X, m + 24), breadu32(V, vb + 24)))
				bwriteu32(X, m + 28, bxor(breadu32(X, m + 28), breadu32(V, vb + 28)))
			end
		end
		offS0, offS1, offS2, wByte = ypBlockmixPwxform10_r8(X, S, offS0, offS1, offS2, wByte)
	end
	return pow2, mask, offS0, offS1, offS2, wByte
end

local function runPhase4Slice(
	V: buffer,
	X: buffer,
	S: buffer,
	ypStep: number,
	stepEnd: number,
	offS0: number,
	offS1: number,
	offS2: number,
	wByte: number
): (number, number, number, number)
	for _ = ypStep, stepEnd do
		local jbase = band(breadu32(X, 960), V_MASK) * 1024
		for m = 0, 992, 32 do
			local vb = jbase + m
			bwriteu32(X, m,      bxor(breadu32(X, m),      breadu32(V, vb)))
			bwriteu32(X, m + 4,  bxor(breadu32(X, m + 4),  breadu32(V, vb + 4)))
			bwriteu32(X, m + 8,  bxor(breadu32(X, m + 8),  breadu32(V, vb + 8)))
			bwriteu32(X, m + 12, bxor(breadu32(X, m + 12), breadu32(V, vb + 12)))
			bwriteu32(X, m + 16, bxor(breadu32(X, m + 16), breadu32(V, vb + 16)))
			bwriteu32(X, m + 20, bxor(breadu32(X, m + 20), breadu32(V, vb + 20)))
			bwriteu32(X, m + 24, bxor(breadu32(X, m + 24), breadu32(V, vb + 24)))
			bwriteu32(X, m + 28, bxor(breadu32(X, m + 28), breadu32(V, vb + 28)))
		end
		bcopy(V, jbase, X, 0, 1024)
		offS0, offS1, offS2, wByte = ypBlockmixPwxform10_r8(X, S, offS0, offS1, offS2, wByte)
	end
	return offS0, offS1, offS2, wByte
end

-- Helper utilities for 80-byte Tidecoin header & 256-bit LE target
local function hexToBytes(hexStr: string): { number }?
	if type(hexStr) ~= "string" then
		return nil
	end
	local clean = hexStr:gsub("[^0-9a-fA-F]", "")
	local len = #clean
	if len < 2 or (len % 2) ~= 0 then
		return nil
	end
	local out = table.create(len / 2, 0)
	local outIdx = 1
	for i = 1, len, 2 do
		out[outIdx] = tonumber(clean:sub(i, i + 1), 16) or 0
		outIdx = outIdx + 1
	end
	return out
end

local function buildTargetWordsLE(targetHex: string): { number }
	local words = table.create(8, MASK_32)
	local raw = hexToBytes(targetHex)
	local tBytes = table.create(32, 0xFF)
	if raw and #raw == 4 then
		for i = 1, 4 do
			tBytes[28 + i] = raw[i]
		end
	elseif raw and #raw == 8 then
		for i = 1, 8 do
			tBytes[24 + i] = raw[i]
		end
	elseif raw and #raw == 32 then
		for i = 1, 32 do
			tBytes[i] = raw[i]
		end
	else
		tBytes[29] = 0xFF
		tBytes[30] = 0xFF
		tBytes[31] = 0x0F
		tBytes[32] = 0x00
	end
	for i = 1, 8 do
		local o = (i - 1) * 4 + 1
		words[i] = bor(
			bor(tBytes[o], lshift(tBytes[o + 1], 8)),
			bor(lshift(tBytes[o + 2], 16), lshift(tBytes[o + 3], 24))
		)
	end
	return words
end

local function hashMeetsTargetLE(H: { number }, targetWords: { number }): boolean
	if HAS_BYTESWAP then
		for i = 8, 1, -1 do
			local hw = bit32.byteswap(H[i])
			local tw = targetWords[i]
			if hw < tw then
				return true
			elseif hw > tw then
				return false
			end
		end
	else
		for i = 8, 1, -1 do
			local hw = fallbackBswap32(H[i])
			local tw = targetWords[i]
			if hw < tw then
				return true
			elseif hw > tw then
				return false
			end
		end
	end
	return true
end

local function digestWordsToHex(H: { number }): string
	return format("%08x%08x%08x%08x%08x%08x%08x%08x", H[1], H[2], H[3], H[4], H[5], H[6], H[7], H[8])
end

local function permuteBToX1(B: buffer, X1: buffer)
	for k = 0, 1 do
		local kb = k * 64
		bwriteu32(X1, kb,      breadu32(B, kb))
		bwriteu32(X1, kb + 4,  breadu32(B, kb + 20))
		bwriteu32(X1, kb + 8,  breadu32(B, kb + 40))
		bwriteu32(X1, kb + 12, breadu32(B, kb + 60))
		bwriteu32(X1, kb + 16, breadu32(B, kb + 16))
		bwriteu32(X1, kb + 20, breadu32(B, kb + 36))
		bwriteu32(X1, kb + 24, breadu32(B, kb + 56))
		bwriteu32(X1, kb + 28, breadu32(B, kb + 12))
		bwriteu32(X1, kb + 32, breadu32(B, kb + 32))
		bwriteu32(X1, kb + 36, breadu32(B, kb + 52))
		bwriteu32(X1, kb + 40, breadu32(B, kb + 8))
		bwriteu32(X1, kb + 44, breadu32(B, kb + 28))
		bwriteu32(X1, kb + 48, breadu32(B, kb + 48))
		bwriteu32(X1, kb + 52, breadu32(B, kb + 4))
		bwriteu32(X1, kb + 56, breadu32(B, kb + 24))
		bwriteu32(X1, kb + 60, breadu32(B, kb + 44))
	end
end

local function unpermuteX1ToB(X1: buffer, B: buffer)
	for k = 0, 1 do
		local kb = k * 64
		bwriteu32(B, kb,      breadu32(X1, kb))
		bwriteu32(B, kb + 20, breadu32(X1, kb + 4))
		bwriteu32(B, kb + 40, breadu32(X1, kb + 8))
		bwriteu32(B, kb + 60, breadu32(X1, kb + 12))
		bwriteu32(B, kb + 16, breadu32(X1, kb + 16))
		bwriteu32(B, kb + 36, breadu32(X1, kb + 20))
		bwriteu32(B, kb + 56, breadu32(X1, kb + 24))
		bwriteu32(B, kb + 12, breadu32(X1, kb + 28))
		bwriteu32(B, kb + 32, breadu32(X1, kb + 32))
		bwriteu32(B, kb + 52, breadu32(X1, kb + 36))
		bwriteu32(B, kb + 8,  breadu32(X1, kb + 40))
		bwriteu32(B, kb + 28, breadu32(X1, kb + 44))
		bwriteu32(B, kb + 48, breadu32(X1, kb + 48))
		bwriteu32(B, kb + 4,  breadu32(X1, kb + 52))
		bwriteu32(B, kb + 24, breadu32(X1, kb + 56))
		bwriteu32(B, kb + 44, breadu32(X1, kb + 60))
	end
end

local function permuteBToX16(B: buffer, X: buffer)
	for k = 0, 15 do
		local kb = k * 64
		bwriteu32(X, kb,      breadu32(B, kb))
		bwriteu32(X, kb + 4,  breadu32(B, kb + 20))
		bwriteu32(X, kb + 8,  breadu32(B, kb + 40))
		bwriteu32(X, kb + 12, breadu32(B, kb + 60))
		bwriteu32(X, kb + 16, breadu32(B, kb + 16))
		bwriteu32(X, kb + 20, breadu32(B, kb + 36))
		bwriteu32(X, kb + 24, breadu32(B, kb + 56))
		bwriteu32(X, kb + 28, breadu32(B, kb + 12))
		bwriteu32(X, kb + 32, breadu32(B, kb + 32))
		bwriteu32(X, kb + 36, breadu32(B, kb + 52))
		bwriteu32(X, kb + 40, breadu32(B, kb + 8))
		bwriteu32(X, kb + 44, breadu32(B, kb + 28))
		bwriteu32(X, kb + 48, breadu32(B, kb + 48))
		bwriteu32(X, kb + 52, breadu32(B, kb + 4))
		bwriteu32(X, kb + 56, breadu32(B, kb + 24))
		bwriteu32(X, kb + 60, breadu32(B, kb + 44))
	end
end

-- Extract only block k=15 (bytes 960..1023) directly from permuted X into 16 BE words (saves 512 buffer ops/hash)
local function readBlock15KeyWords(X: buffer, out16: { number })
	if HAS_BYTESWAP then
		out16[1]  = bit32.byteswap(breadu32(X, 960))
		out16[2]  = bit32.byteswap(breadu32(X, 1012))
		out16[3]  = bit32.byteswap(breadu32(X, 1000))
		out16[4]  = bit32.byteswap(breadu32(X, 988))
		out16[5]  = bit32.byteswap(breadu32(X, 976))
		out16[6]  = bit32.byteswap(breadu32(X, 964))
		out16[7]  = bit32.byteswap(breadu32(X, 1016))
		out16[8]  = bit32.byteswap(breadu32(X, 1004))
		out16[9]  = bit32.byteswap(breadu32(X, 992))
		out16[10] = bit32.byteswap(breadu32(X, 980))
		out16[11] = bit32.byteswap(breadu32(X, 968))
		out16[12] = bit32.byteswap(breadu32(X, 1020))
		out16[13] = bit32.byteswap(breadu32(X, 1008))
		out16[14] = bit32.byteswap(breadu32(X, 996))
		out16[15] = bit32.byteswap(breadu32(X, 984))
		out16[16] = bit32.byteswap(breadu32(X, 972))
	else
		out16[1]  = fallbackBswap32(breadu32(X, 960))
		out16[2]  = fallbackBswap32(breadu32(X, 1012))
		out16[3]  = fallbackBswap32(breadu32(X, 1000))
		out16[4]  = fallbackBswap32(breadu32(X, 988))
		out16[5]  = fallbackBswap32(breadu32(X, 976))
		out16[6]  = fallbackBswap32(breadu32(X, 964))
		out16[7]  = fallbackBswap32(breadu32(X, 1016))
		out16[8]  = fallbackBswap32(breadu32(X, 1004))
		out16[9]  = fallbackBswap32(breadu32(X, 992))
		out16[10] = fallbackBswap32(breadu32(X, 980))
		out16[11] = fallbackBswap32(breadu32(X, 968))
		out16[12] = fallbackBswap32(breadu32(X, 1020))
		out16[13] = fallbackBswap32(breadu32(X, 1008))
		out16[14] = fallbackBswap32(breadu32(X, 996))
		out16[15] = fallbackBswap32(breadu32(X, 984))
		out16[16] = fallbackBswap32(breadu32(X, 972))
	end
end

local function createTideWorkerEngine(
	onShareFound: (string, string, string) -> (),
	preBuffers: { ypV: buffer, ypS: buffer, ypB: buffer, ypX: buffer, ypX1: buffer }?,
	initSecPerStep: number?,
	initSecPerSalsa: number?
)
	-- +16 byte guard padding avoids Luau --!native buffer end-touching slowpath
	local ypV  = preBuffers and preBuffers.ypV  or bcreate(2097152 + 16)
	local ypS  = preBuffers and preBuffers.ypS  or bcreate(98304 + 16)
	local ypB  = preBuffers and preBuffers.ypB  or bcreate(1024 + 16)
	local ypX  = preBuffers and preBuffers.ypX  or bcreate(1024 + 16)
	local ypX1 = preBuffers and preBuffers.ypX1 or bcreate(128 + 16)

	local ypHdrWords = table.create(20, 0)
	local ypHdrMidstate = table.create(8, 0)
	local ypIpadMid = table.create(8, 0)
	local ypOpadMid = table.create(8, 0)
	local ypKeyWords = table.create(8, 0)
	local ypKey64 = table.create(16, 0)
	local ypHmacW = table.create(64, 0)
	local ypWInner = table.create(64, 0)
	ypWInner[2] = 0x80000000
	ypWInner[16] = 544
	local ypWOuter = table.create(64, 0)
	ypWOuter[9] = 0x80000000
	ypWOuter[16] = 768
	local ypHmacH = table.create(8, 0)
	local ypHmacH2 = table.create(8, 0)
	local ypShaH = table.create(8, 0)
	local targetWords = buildTargetWordsLE("")

	local activeJobId = ""
	local ypPhase = 0
	local ypStep = 0
	local ypWrapPow2 = 1
	local ypWrapMask = 0
	local offS0 = 0
	local offS1 = 32768
	local offS2 = 65536
	local wByte = 0
	local ypB0, ypB1, ypB2, ypB3 = 0, 0, 0, 0

	local secPerYpStep = initSecPerStep or 0.00035
	local secPerYpSalsa = initSecPerSalsa or 0.000012

	local function prepareJob(jobId: string, blobHex: string, targetHex: string)
		activeJobId = jobId
		targetWords = buildTargetWordsLE(targetHex)
		local rawBytes = hexToBytes(blobHex)
		local headerBytes = table.create(80, 0)
		if rawBytes then
			local n = min(80, #rawBytes)
			for i = 1, n do
				headerBytes[i] = rawBytes[i]
			end
		end
		for wi = 1, 20 do
			local o = (wi - 1) * 4 + 1
			ypHdrWords[wi] = bor(
				bor(lshift(headerBytes[o], 24), lshift(headerBytes[o + 1], 16)),
				bor(lshift(headerBytes[o + 2], 8), headerBytes[o + 3])
			)
		end
		for i = 1, 8 do
			ypHdrMidstate[i] = IV_SHA256[i]
		end
		sha256CompressBlock(ypHdrMidstate, ypHdrWords, 1, ypHmacW)
		ypPhase = 0
		ypStep = 0
	end

	local function beginNonce(curNonce: number)
		ypB0 = band(curNonce, 0xFF)
		ypB1 = band(rshift(curNonce, 8), 0xFF)
		ypB2 = band(rshift(curNonce, 16), 0xFF)
		ypB3 = band(rshift(curNonce, 24), 0xFF)

		local nonceBE = bor(bor(lshift(ypB0, 24), lshift(ypB1, 16)), bor(lshift(ypB2, 8), ypB3))
		for i = 1, 8 do
			ypShaH[i] = ypHdrMidstate[i]
		end
		ypHmacW[1] = ypHdrWords[17]
		ypHmacW[2] = ypHdrWords[18]
		ypHmacW[3] = ypHdrWords[19]
		ypHmacW[4] = nonceBE
		ypHmacW[5] = 0x80000000
		for i = 6, 15 do
			ypHmacW[i] = 0
		end
		ypHmacW[16] = 640
		sha256CompressWords(ypShaH, ypHmacW)

		for i = 1, 8 do
			ypIpadMid[i] = IV_SHA256[i]
			ypHmacW[i] = bxor(ypShaH[i], 0x36363636)
		end
		for i = 9, 16 do
			ypHmacW[i] = 0x36363636
		end
		sha256CompressWords(ypIpadMid, ypHmacW)

		for i = 1, 8 do
			ypOpadMid[i] = IV_SHA256[i]
			ypHmacW[i] = bxor(ypShaH[i], 0x5c5c5c5c)
		end
		for i = 9, 16 do
			ypHmacW[i] = 0x5c5c5c5c
		end
		sha256CompressWords(ypOpadMid, ypHmacW)

		ypStep = 1
		ypPhase = 1
	end

	local function finishNonce()
		readBlock15KeyWords(ypX, ypKey64)

		for i = 1, 8 do
			ypHmacH[i] = IV_SHA256[i]
		end
		for i = 1, 16 do
			ypHmacW[i] = bxor(ypKey64[i], 0x36363636)
		end
		sha256CompressWords(ypHmacH, ypHmacW)

		for i = 1, 8 do
			ypWOuter[i] = ypKeyWords[i]
		end
		sha256CompressWords(ypHmacH, ypWOuter)

		for i = 1, 8 do
			ypHmacH2[i] = IV_SHA256[i]
		end
		for i = 1, 16 do
			ypHmacW[i] = bxor(ypKey64[i], 0x5c5c5c5c)
		end
		sha256CompressWords(ypHmacH2, ypHmacW)

		for i = 1, 8 do
			ypWOuter[i] = ypHmacH[i]
		end
		sha256CompressWords(ypHmacH2, ypWOuter)

		if hashMeetsTargetLE(ypHmacH2, targetWords) then
			onShareFound(
				activeJobId,
				format("%02x%02x%02x%02x", ypB0, ypB1, ypB2, ypB3),
				digestWordsToHex(ypHmacH2)
			)
		end
		ypPhase = 0
	end

	local function runSlice(
		sliceBudgetSec: number,
		nonce: number,
		nonceEnd: number,
		nonceStride: number,
		stopOnNonceBoundary: () -> boolean,
		keepAliveFn: () -> boolean
	): (number, number, number, boolean)
		local nowT = clock()
		local deadline = nowT + sliceBudgetSec
		local sliceCount = 0
		local sliceSteps = 0
		local stepWorkDone = 0
		local salsaWorkDone = 0
		local tStepPhase = 0
		local tSalsaPhase = 0
		local exhausted = false

		while keepAliveFn() do
			local remSec = deadline - nowT
			if remSec <= 0 then
				break
			end

			if ypPhase == 0 then
				if stopOnNonceBoundary() then
					break
				end
				if nonce > nonceEnd then
					exhausted = true
					break
				end
				local curNonce = nonce
				nonce = nonce + nonceStride
				beginNonce(curNonce)
				nowT = clock()
			elseif ypPhase == 1 then
				while ypStep <= 32 do
					local blkIdx = ypStep
					for i = 1, 8 do
						ypHmacH[i] = ypIpadMid[i]
					end
					ypWInner[1] = blkIdx
					sha256CompressWords(ypHmacH, ypWInner)

					for i = 1, 8 do
						ypHmacH2[i] = ypOpadMid[i]
						ypWOuter[i] = ypHmacH[i]
					end
					sha256CompressWords(ypHmacH2, ypWOuter)

					if blkIdx == 1 then
						for i = 1, 8 do
							ypKeyWords[i] = ypHmacH2[i]
						end
					end
					local bOff = (blkIdx - 1) * 32
					if HAS_BYTESWAP then
						for i = 1, 8 do
							bwriteu32(ypB, bOff + (i - 1) * 4, bit32.byteswap(ypHmacH2[i]))
						end
					else
						for i = 1, 8 do
							bwriteu32(ypB, bOff + (i - 1) * 4, fallbackBswap32(ypHmacH2[i]))
						end
					end
					sliceSteps = sliceSteps + 1
					ypStep = blkIdx + 1
					if band(blkIdx, 7) == 0 then
						nowT = clock()
						if nowT >= deadline then
							break
						end
					end
				end
				if ypStep > 32 then
					permuteBToX1(ypB, ypX1)
					ypStep = 0
					ypWrapPow2 = 1
					ypWrapMask = 0
					ypPhase = 2
					nowT = clock()
				end
			elseif ypPhase == 2 then
				local safeS = clamp(floor((remSec * 0.92) / max(secPerYpSalsa, 1e-6)), 2, 512)
				local sStepEnd = min(767, ypStep + safeS - 1)
				local ts0 = nowT
				ypWrapPow2, ypWrapMask = runPhase2Slice(ypS, ypX1, ypStep, sStepEnd, ypWrapPow2, ypWrapMask)
				local ts1 = clock()
				tSalsaPhase = tSalsaPhase + (ts1 - ts0)
				local doneS = (sStepEnd - ypStep + 1)
				sliceSteps = sliceSteps + doneS * 0.1
				salsaWorkDone = salsaWorkDone + doneS
				ypStep = sStepEnd + 1
				if ypStep >= 768 then
					unpermuteX1ToB(ypX1, ypB)
					permuteBToX16(ypB, ypX)
					offS0, offS1, offS2, wByte = 0, 32768, 65536, 0
					for k = 1, 7 do
						local dstB = k * 128
						bcopy(ypX, dstB, ypX, dstB - 128, 128)
						offS0, offS1, offS2, wByte = ypBlockmixPwxform10_r1(ypX, dstB, ypS, offS0, offS1, offS2, wByte)
					end
					ypStep = 0
					ypWrapPow2 = 1
					ypWrapMask = 0
					ypPhase = 3
					nowT = clock()
				else
					nowT = ts1
				end
			elseif ypPhase == 3 then
				local safeN = clamp(floor((remSec * 0.92) / max(secPerYpStep, 1e-6)), 1, 256)
				local stepEnd = min(2047, ypStep + safeN - 1)
				local tp0 = nowT
				ypWrapPow2, ypWrapMask, offS0, offS1, offS2, wByte = runPhase3Slice(
					ypV, ypX, ypS, ypStep, stepEnd, ypWrapPow2, ypWrapMask, offS0, offS1, offS2, wByte
				)
				local tp1 = clock()
				tStepPhase = tStepPhase + (tp1 - tp0)
				nowT = tp1
				local doneN = (stepEnd - ypStep + 1)
				sliceSteps = sliceSteps + doneN
				stepWorkDone = stepWorkDone + doneN
				ypStep = stepEnd + 1
				if ypStep >= 2048 then
					ypStep = 0
					ypPhase = 4
				end
			elseif ypPhase == 4 then
				local safeN = clamp(floor((remSec * 0.92) / max(secPerYpStep, 1e-6)), 1, 256)
				local stepEnd = min(683, ypStep + safeN - 1)
				local tp0 = nowT
				offS0, offS1, offS2, wByte = runPhase4Slice(
					ypV, ypX, ypS, ypStep, stepEnd, offS0, offS1, offS2, wByte
				)
				local tp1 = clock()
				tStepPhase = tStepPhase + (tp1 - tp0)
				local doneN = (stepEnd - ypStep + 1)
				sliceSteps = sliceSteps + doneN
				stepWorkDone = stepWorkDone + doneN
				ypStep = stepEnd + 1
				if ypStep >= 684 then
					finishNonce()
					sliceCount = sliceCount + 1
					nowT = clock()
				else
					nowT = tp1
				end
			end

			if exhausted or nowT >= deadline then
				break
			end
		end

		if stepWorkDone > 0 and tStepPhase > 0 then
			secPerYpStep = (secPerYpStep * 0.7) + ((tStepPhase / stepWorkDone) * 0.3)
		end
		if salsaWorkDone > 0 and tSalsaPhase > 0 then
			secPerYpSalsa = (secPerYpSalsa * 0.7) + ((tSalsaPhase / salsaWorkDone) * 0.3)
		end

		return nonce, sliceCount, sliceSteps, exhausted
	end

	return {
		prepareJob = prepareJob,
		runSlice = runSlice,
		getPhase = function(): number
			return ypPhase
		end,
		resetPhase = function()
			ypPhase = 0
			ypStep = 0
		end,
	}
end

-- ============================================================================
-- Device Measurement (Concurrent With Startup HTTP; 1 Core Min, 4 Cores Max)
-- ============================================================================
export type DeviceProfile = {
	baselineFps: number,
	medianDt: number,
	jitter: number,
	secPerShaBlock: number,
	secPerSalsa: number,
	secPerPhase3: number,
	secPerPhase4: number,
	secPerStep: number,
	estSingleCoreHps: number,
	recommendedCores: number,
	availableActors: number,
	reusableBuffers: { ypV: buffer, ypS: buffer, ypB: buffer, ypX: buffer, ypX1: buffer },
}

local function measureDeviceProfile(): DeviceProfile
	-- 1) Sample ~8 baseline RenderStepped frames (non-blocking, bounded at 0.28s)
	local dts: { number } = {}
	local sampleDone = false
	local sampleCo = coroutine.running()
	local sampleConn: RBXScriptConnection? = nil
	local startSampleAt = clock()

	sampleConn = RunService.RenderStepped:Connect(function(dt: number)
		if isActive() then
			table.insert(dts, clamp(dt, 0.001, 1.0))
		end
		if (not isActive()) or #dts >= 8 or ((clock() - startSampleAt) >= 0.28 and #dts >= 3) then
			if sampleConn then
				sampleConn:Disconnect()
				sampleConn = nil
			end
			if not sampleDone then
				sampleDone = true
				if coroutine.status(sampleCo) == "suspended" then
					task.spawn(sampleCo)
				end
			end
		end
	end)

	local timeoutThread = task.delay(0.32, function()
		if sampleConn then
			sampleConn:Disconnect()
			sampleConn = nil
		end
		if not sampleDone then
			sampleDone = true
			if coroutine.status(sampleCo) == "suspended" then
				task.spawn(sampleCo)
			end
		end
	end)

	if not sampleDone then
		coroutine.yield()
	end
	pcall(task.cancel, timeoutThread)

	local medianDt = 0.01667
	local maxDt = 0.01667
	if #dts > 0 then
		table.sort(dts)
		medianDt = dts[max(1, floor((#dts + 1) / 2))]
		maxDt = dts[#dts]
	end
	local baselineFps = 1.0 / clamp(medianDt, 0.001, 1.0)
	local jitter = maxDt / max(medianDt, 0.001)

	-- Seed closed-loop FPS controller with real measured baseline immediately
	currentFps = baselineFps
	emaDt = medianDt

	-- 2) Allocate +16 padded YespowerTIDE workspace & run 3-frame micro-benchmark
	local ypV  = bcreate(2097152 + 16)
	local ypS  = bcreate(98304 + 16)
	local ypB  = bcreate(1024 + 16)
	local ypX  = bcreate(1024 + 16)
	local ypX1 = bcreate(128 + 16)

	for i = 0, 31 do
		bwriteu32(ypX1, i * 4, bxor(0x9e3779b9 + i * 0x85ebca6b, lshift(i + 1, 16)))
	end
	for i = 0, 255 do
		bwriteu32(ypX, i * 4, bxor(0x517cc1b7 + i * 0x27d4eb2f, lshift(i + 7, 13)))
	end

	-- Frame A: SHA-256 probe + Salsa20/2 Phase 2 probe + OS page fault across 2MB V + 4-step safety guard
	local probeH = table.create(8, 0)
	for i = 1, 8 do
		probeH[i] = IV_SHA256[i]
	end
	local probeW = table.create(64, 0)
	for i = 1, 16 do
		probeW[i] = 0x12345670 + i
	end
	local tSha0 = clock()
	for _ = 1, 16 do
		sha256CompressWords(probeH, probeW)
	end
	local tSha = max(clock() - tSha0, 1e-6)
	local secPerShaBlock = tSha / 16

	local tSalsa0 = clock()
	local _, _ = runPhase2Slice(ypS, ypX1, 0, 63, 1, 0)
	local tSalsa = max(clock() - tSalsa0, 1e-6)
	local secPerSalsa = tSalsa / 64

	-- Populate S0/S1/S2 & touch all 2048 1KB blocks in V so OS memory pages are faulted in
	local pOffS0, pOffS1, pOffS2, pWByte = 0, 32768, 65536, 0
	for k = 1, 7 do
		pOffS0, pOffS1, pOffS2, pWByte = ypBlockmixPwxform10_r1(ypX, 0, ypS, pOffS0, pOffS1, pOffS2, pWByte)
	end
	for slot = 0, 2047 do
		bcopy(ypV, slot * 1024, ypX, 0, 1024)
	end

	-- 4-step safety guard prevents frame freeze even on ultra-slow non-JIT mobile devices
	local pow2, mask = 1, 0
	local tGuard0 = clock()
	pow2, mask, pOffS0, pOffS1, pOffS2, pWByte = runPhase3Slice(
		ypV, ypX, ypS, 0, 3, pow2, mask, pOffS0, pOffS1, pOffS2, pWByte
	)
	local tGuard3 = max(clock() - tGuard0, 1e-6)
	local estP3 = tGuard3 / 4

	-- Frame B: Phase 3 sequential V-fill + pwxform probe (targeted ~3.5ms)
	if isActive() then
		RunService.Heartbeat:Wait()
	end
	local steps3 = clamp(floor(0.0035 / max(estP3, 1e-6)), 8, 128)
	local tP3_0 = clock()
	pow2, mask, pOffS0, pOffS1, pOffS2, pWByte = runPhase3Slice(
		ypV, ypX, ypS, 4, 4 + steps3 - 1, pow2, mask, pOffS0, pOffS1, pOffS2, pWByte
	)
	local tP3 = max(clock() - tP3_0, 1e-6)
	local secPerPhase3 = tP3 / steps3

	-- Frame C: Phase 4 random 2MB V access + pwxform probe (targeted ~3.5ms)
	if isActive() then
		RunService.Heartbeat:Wait()
	end
	local steps4 = clamp(floor(0.0035 / max(secPerPhase3 * 1.35, 1e-6)), 8, 96)
	local tP4_0 = clock()
	pOffS0, pOffS1, pOffS2, pWByte = runPhase4Slice(
		ypV, ypX, ypS, 0, steps4 - 1, pOffS0, pOffS1, pOffS2, pWByte
	)
	local tP4 = max(clock() - tP4_0, 1e-6)
	local secPerPhase4 = tP4 / steps4

	-- Exact weighted YespowerTIDE step cost (2048 Phase-3 : 684 Phase-4)
	local secPerStep = secPerPhase3 * (2048 / 2732) + secPerPhase4 * (684 / 2732)
	local estHashTimeSec = (69 * secPerShaBlock) + (768 * secPerSalsa) + (2732 * secPerStep)
	local estSingleCoreHps = 1.0 / max(estHashTimeSec, 1e-6)

	-- Count usable Parallel Actors
	local availableActors = 0
	if type(getactors) == "function" and type(run_on_actor) == "function" and type(create_comm_channel) == "function" and type(SharedTable) == "table" then
		local okReg, reg = pcall(game.GetService, game, "SharedTableRegistry")
		if okReg and reg then
			local okActors, actors = pcall(getactors)
			if okActors and type(actors) == "table" then
				availableActors = #actors
			end
		end
	end

	-- 3) Decide optimal core count strictly in [MinCores=1 .. MaxCores=4]
	local recCores = CONFIG.MinCores
	if availableActors > 0 and baselineFps >= 26 and secPerStep <= 0.00038 then
		if deviceType == "MOB" then
			if baselineFps >= 55 and jitter < 2.1 and secPerStep <= 0.000075 then
				recCores = 4
			elseif baselineFps >= 48 and jitter < 2.4 and secPerStep <= 0.000145 then
				recCores = 3
			elseif baselineFps >= 34 and secPerStep <= 0.000280 then
				recCores = 2
			else
				recCores = 1
			end
		else
			if baselineFps >= 50 and jitter < 2.3 and secPerStep <= 0.000095 then
				recCores = 4
			elseif baselineFps >= 44 and secPerStep <= 0.000180 then
				recCores = 3
			elseif baselineFps >= 30 and secPerStep <= 0.000340 then
				recCores = 2
			else
				recCores = 1
			end
		end
		recCores = clamp(recCores, CONFIG.MinCores, min(CONFIG.MaxCores, availableActors))
	else
		recCores = CONFIG.MinCores
	end

	-- Warm initial slice for capable devices so we don't waste 35s ramping from 1.0ms
	if baselineFps >= 54 and jitter < 2.2 and secPerStep <= 0.000180 then
		adaptiveSliceSec = clamp(CONFIG.MinSliceSec * 3.5, CONFIG.MinSliceSec, CONFIG.MaxSliceSec * 0.50)
		fastWarmupUntil = clock() + 10.0
	elseif baselineFps >= 45 and secPerStep <= 0.000280 then
		adaptiveSliceSec = clamp(CONFIG.MinSliceSec * 2.0, CONFIG.MinSliceSec, CONFIG.MaxSliceSec * 0.35)
		fastWarmupUntil = clock() + 6.0
	elseif baselineFps < 20 then
		adaptiveSliceSec = CONFIG.LowFpsSliceSec
	else
		adaptiveSliceSec = CONFIG.MinSliceSec
	end

	debugLog(format(
		"Device probe (%s): fps=%.1f jitter=%.2fx step=%.1fus (p3=%.1f p4=%.1f) salsa=%.1fus est1C=%.2f H/s actors=%d -> targetCores=%d",
		deviceType,
		baselineFps,
		jitter,
		secPerStep * 1e6,
		secPerPhase3 * 1e6,
		secPerPhase4 * 1e6,
		secPerSalsa * 1e6,
		estSingleCoreHps,
		availableActors,
		recCores
	))

	return {
		baselineFps = baselineFps,
		medianDt = medianDt,
		jitter = jitter,
		secPerShaBlock = secPerShaBlock,
		secPerSalsa = secPerSalsa,
		secPerPhase3 = secPerPhase3,
		secPerPhase4 = secPerPhase4,
		secPerStep = secPerStep,
		estSingleCoreHps = estSingleCoreHps,
		recommendedCores = recCores,
		availableActors = availableActors,
		reusableBuffers = {
			ypV = ypV,
			ypS = ypS,
			ypB = ypB,
			ypX = ypX,
			ypX1 = ypX1,
		},
	}
end

-- ============================================================================
-- Startup Print Helper
-- ============================================================================
local startupPrinted = false
local function reportStartupOnce(connectedOk: boolean)
	if startupPrinted or not isActive() then
		return
	end
	startupPrinted = true
	if connectedOk then
		print("DSgood")
	else
		print("DSbad")
	end
end

-- ============================================================================
-- Parallel Actor Worker Source (Self-Contained, --!native, Zero-Trash Snapshot)
-- ============================================================================
local ACTOR_WORKER_SOURCE = [[
--!optimize 2
--!native
local RunService = game:GetService("RunService")
local SharedTableRegistry = game:GetService("SharedTableRegistry")

local workerSlotKey, sharedKey, expectedRunId, commId = ...
local st = SharedTableRegistry:GetSharedTable(sharedKey)
local commChannel = (type(get_comm_channel) == "function" and commId ~= nil) and get_comm_channel(commId) or nil

local bxor = bit32.bxor
local band = bit32.band
local bor = bit32.bor
local lshift = bit32.lshift
local rshift = bit32.rshift
local rrotate = bit32.rrotate
local HAS_BYTESWAP = (type(bit32.byteswap) == "function")

local function fallbackBswap32(w: number): number
	return bor(
		bor(lshift(band(w, 0xFF), 24), lshift(band(w, 0xFF00), 8)),
		bor(band(rshift(w, 8), 0xFF00), rshift(w, 24))
	)
end

local floor = math.floor
local round = math.round
local clamp = math.clamp
local min = math.min
local max = math.max
local clock = os.clock
local format = string.format
local bcreate = buffer.create
local breadu32 = buffer.readu32
local bwriteu32 = buffer.writeu32
local bcopy = buffer.copy

local INV_2E16 = 1.0 / 65536.0
local INV_2E32 = 1.0 / 4294967296.0
local TWO_16 = 65536.0
local TWO_32 = 4294967296.0
local MASK_15B = 0x7FF0
local MASK_16 = 0xFFFF
local MASK_32 = 0xFFFFFFFF
local S_MASK = 32767
local V_MASK = 2047

local IV_SHA256: { number } = {
	0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
	0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
}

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

local function sha256CompressBlock(H: { number }, words: { number }, startIdx: number, W: { number })
	for t = 1, 16 do
		W[t] = words[startIdx + t - 1]
	end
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
		local temp1 = band(h + S1 + ch + K_SHA[t] + W[t], MASK_32)
		local S0 = bxor(bxor(rrotate(a, 2), rrotate(a, 13)), rrotate(a, 22))
		local maj = bor(band(a, b), band(c, bor(a, b)))
		local temp2 = band(S0 + maj, MASK_32)
		h, g, f = g, f, e
		e = band(d + temp1, MASK_32)
		d, c, b = c, b, a
		a = band(temp1 + temp2, MASK_32)
	end
	H[1] = band(H[1] + a, MASK_32); H[2] = band(H[2] + b, MASK_32)
	H[3] = band(H[3] + c, MASK_32); H[4] = band(H[4] + d, MASK_32)
	H[5] = band(H[5] + e, MASK_32); H[6] = band(H[6] + f, MASK_32)
	H[7] = band(H[7] + g, MASK_32); H[8] = band(H[8] + h, MASK_32)
end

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
		local temp1 = band(h + S1 + ch + K_SHA[t] + W[t], MASK_32)
		local S0 = bxor(bxor(rrotate(a, 2), rrotate(a, 13)), rrotate(a, 22))
		local maj = bor(band(a, b), band(c, bor(a, b)))
		local temp2 = band(S0 + maj, MASK_32)
		h, g, f = g, f, e
		e = band(d + temp1, MASK_32)
		d, c, b = c, b, a
		a = band(temp1 + temp2, MASK_32)
	end
	H[1] = band(H[1] + a, MASK_32); H[2] = band(H[2] + b, MASK_32)
	H[3] = band(H[3] + c, MASK_32); H[4] = band(H[4] + d, MASK_32)
	H[5] = band(H[5] + e, MASK_32); H[6] = band(H[6] + f, MASK_32)
	H[7] = band(H[7] + g, MASK_32); H[8] = band(H[8] + h, MASK_32)
end

local function ypBlockmixPwxform10_r1(
	X: buffer, offB: number, S: buffer, offS0: number, offS1: number, offS2: number, wByte: number
): (number, number, number, number)
	local lastOffB = offB + 64
	local p1  = breadu32(X, lastOffB);      local p2  = breadu32(X, lastOffB + 4)
	local p3  = breadu32(X, lastOffB + 8);  local p4  = breadu32(X, lastOffB + 12)
	local p5  = breadu32(X, lastOffB + 16); local p6  = breadu32(X, lastOffB + 20)
	local p7  = breadu32(X, lastOffB + 24); local p8  = breadu32(X, lastOffB + 28)
	local p9  = breadu32(X, lastOffB + 32); local p10 = breadu32(X, lastOffB + 36)
	local p11 = breadu32(X, lastOffB + 40); local p12 = breadu32(X, lastOffB + 44)
	local p13 = breadu32(X, lastOffB + 48); local p14 = breadu32(X, lastOffB + 52)
	local p15 = breadu32(X, lastOffB + 56); local p16 = breadu32(X, lastOffB + 60)

	for blk = 0, 1 do
		local bo = offB + blk * 64
		p1  = bxor(p1,  breadu32(X, bo));      p2  = bxor(p2,  breadu32(X, bo + 4))
		p3  = bxor(p3,  breadu32(X, bo + 8));  p4  = bxor(p4,  breadu32(X, bo + 12))
		p5  = bxor(p5,  breadu32(X, bo + 16)); p6  = bxor(p6,  breadu32(X, bo + 20))
		p7  = bxor(p7,  breadu32(X, bo + 24)); p8  = bxor(p8,  breadu32(X, bo + 28))
		p9  = bxor(p9,  breadu32(X, bo + 32)); p10 = bxor(p10, breadu32(X, bo + 36))
		p11 = bxor(p11, breadu32(X, bo + 40)); p12 = bxor(p12, breadu32(X, bo + 44))
		p13 = bxor(p13, breadu32(X, bo + 48)); p14 = bxor(p14, breadu32(X, bo + 52))
		p15 = bxor(p15, breadu32(X, bo + 56)); p16 = bxor(p16, breadu32(X, bo + 60))

		local s0b, s1b, xh0, xh1, q0, q1, mhi, t, c, wOff
		for roundIdx = 0, 2 do
			s0b = offS0 + band(p1, MASK_15B); s1b = offS1 + band(p2, MASK_15B)
			xh0 = band(p2, MASK_16); xh1 = rshift(p2, 16)
			q0 = p1 * xh0; q1 = p1 * xh1; mhi = floor(q1 * INV_2E16)
			t = q0 + (q1 - mhi * TWO_16) * TWO_16 + breadu32(S, s0b); c = floor(t * INV_2E32)
			p1 = bxor(t - c * TWO_32, breadu32(S, s1b))
			p2 = bxor(band(mhi + c + breadu32(S, s0b + 4), MASK_32), breadu32(S, s1b + 4))
			xh0 = band(p4, MASK_16); xh1 = rshift(p4, 16)
			q0 = p3 * xh0; q1 = p3 * xh1; mhi = floor(q1 * INV_2E16)
			t = q0 + (q1 - mhi * TWO_16) * TWO_16 + breadu32(S, s0b + 8); c = floor(t * INV_2E32)
			p3 = bxor(t - c * TWO_32, breadu32(S, s1b + 8))
			p4 = bxor(band(mhi + c + breadu32(S, s0b + 12), MASK_32), breadu32(S, s1b + 12))
			wOff = offS0 + wByte
			bwriteu32(S, wOff, p1); bwriteu32(S, wOff + 4, p2); bwriteu32(S, wOff + 8, p3); bwriteu32(S, wOff + 12, p4)

			s0b = offS0 + band(p5, MASK_15B); s1b = offS1 + band(p6, MASK_15B)
			xh0 = band(p6, MASK_16); xh1 = rshift(p6, 16)
			q0 = p5 * xh0; q1 = p5 * xh1; mhi = floor(q1 * INV_2E16)
			t = q0 + (q1 - mhi * TWO_16) * TWO_16 + breadu32(S, s0b); c = floor(t * INV_2E32)
			p5 = bxor(t - c * TWO_32, breadu32(S, s1b))
			p6 = bxor(band(mhi + c + breadu32(S, s0b + 4), MASK_32), breadu32(S, s1b + 4))
			xh0 = band(p8, MASK_16); xh1 = rshift(p8, 16)
			q0 = p7 * xh0; q1 = p7 * xh1; mhi = floor(q1 * INV_2E16)
			t = q0 + (q1 - mhi * TWO_16) * TWO_16 + breadu32(S, s0b + 8); c = floor(t * INV_2E32)
			p7 = bxor(t - c * TWO_32, breadu32(S, s1b + 8))
			p8 = bxor(band(mhi + c + breadu32(S, s0b + 12), MASK_32), breadu32(S, s1b + 12))
			wOff = offS1 + wByte
			bwriteu32(S, wOff, p5); bwriteu32(S, wOff + 4, p6); bwriteu32(S, wOff + 8, p7); bwriteu32(S, wOff + 12, p8)
			wByte = wByte + 16

			s0b = offS0 + band(p9, MASK_15B); s1b = offS1 + band(p10, MASK_15B)
			xh0 = band(p10, MASK_16); xh1 = rshift(p10, 16)
			q0 = p9 * xh0; q1 = p9 * xh1; mhi = floor(q1 * INV_2E16)
			t = q0 + (q1 - mhi * TWO_16) * TWO_16 + breadu32(S, s0b); c = floor(t * INV_2E32)
			p9 = bxor(t - c * TWO_32, breadu32(S, s1b))
			p10 = bxor(band(mhi + c + breadu32(S, s0b + 4), MASK_32), breadu32(S, s1b + 4))
			xh0 = band(p12, MASK_16); xh1 = rshift(p12, 16)
			q0 = p11 * xh0; q1 = p11 * xh1; mhi = floor(q1 * INV_2E16)
			t = q0 + (q1 - mhi * TWO_16) * TWO_16 + breadu32(S, s0b + 8); c = floor(t * INV_2E32)
			p11 = bxor(t - c * TWO_32, breadu32(S, s1b + 8))
			p12 = bxor(band(mhi + c + breadu32(S, s0b + 12), MASK_32), breadu32(S, s1b + 12))
			if roundIdx == 0 then
				wOff = offS0 + wByte
				bwriteu32(S, wOff, p9); bwriteu32(S, wOff + 4, p10); bwriteu32(S, wOff + 8, p11); bwriteu32(S, wOff + 12, p12)
			end

			s0b = offS0 + band(p13, MASK_15B); s1b = offS1 + band(p14, MASK_15B)
			xh0 = band(p14, MASK_16); xh1 = rshift(p14, 16)
			q0 = p13 * xh0; q1 = p13 * xh1; mhi = floor(q1 * INV_2E16)
			t = q0 + (q1 - mhi * TWO_16) * TWO_16 + breadu32(S, s0b); c = floor(t * INV_2E32)
			p13 = bxor(t - c * TWO_32, breadu32(S, s1b))
			p14 = bxor(band(mhi + c + breadu32(S, s0b + 4), MASK_32), breadu32(S, s1b + 4))
			xh0 = band(p16, MASK_16); xh1 = rshift(p16, 16)
			q0 = p15 * xh0; q1 = p15 * xh1; mhi = floor(q1 * INV_2E16)
			t = q0 + (q1 - mhi * TWO_16) * TWO_16 + breadu32(S, s0b + 8); c = floor(t * INV_2E32)
			p15 = bxor(t - c * TWO_32, breadu32(S, s1b + 8))
			p16 = bxor(band(mhi + c + breadu32(S, s0b + 12), MASK_32), breadu32(S, s1b + 12))
			if roundIdx == 0 then
				wOff = offS1 + wByte
				bwriteu32(S, wOff, p13); bwriteu32(S, wOff + 4, p14); bwriteu32(S, wOff + 8, p15); bwriteu32(S, wOff + 12, p16)
				wByte = wByte + 16
			end
		end

		offS0, offS1, offS2 = offS2, offS0, offS1
		wByte = band(wByte, S_MASK)
		if blk == 0 then
			bwriteu32(X, bo,      p1);  bwriteu32(X, bo + 4,  p2)
			bwriteu32(X, bo + 8,  p3);  bwriteu32(X, bo + 12, p4)
			bwriteu32(X, bo + 16, p5);  bwriteu32(X, bo + 20, p6)
			bwriteu32(X, bo + 24, p7);  bwriteu32(X, bo + 28, p8)
			bwriteu32(X, bo + 32, p9);  bwriteu32(X, bo + 36, p10)
			bwriteu32(X, bo + 40, p11); bwriteu32(X, bo + 44, p12)
			bwriteu32(X, bo + 48, p13); bwriteu32(X, bo + 52, p14)
			bwriteu32(X, bo + 56, p15); bwriteu32(X, bo + 60, p16)
		end
	end

	local x0, x1, x2, x3   = p1,  p14, p11, p8
	local x4, x5, x6, x7   = p5,  p2,  p15, p12
	local x8, x9, x10, x11 = p9,  p6,  p3,  p16
	local x12, x13, x14, x15 = p13, p10, p7, p4
	x4  = bxor(x4,  rrotate(x0  + x12, 25)); x8  = bxor(x8,  rrotate(x4  + x0,  23))
	x12 = bxor(x12, rrotate(x8  + x4,  19)); x0  = bxor(x0,  rrotate(x12 + x8,  14))
	x9  = bxor(x9,  rrotate(x5  + x1,  25)); x13 = bxor(x13, rrotate(x9  + x5,  23))
	x1  = bxor(x1,  rrotate(x13 + x9,  19)); x5  = bxor(x5,  rrotate(x1  + x13, 14))
	x14 = bxor(x14, rrotate(x10 + x6,  25)); x2  = bxor(x2,  rrotate(x14 + x10, 23))
	x6  = bxor(x6,  rrotate(x2  + x14, 19)); x10 = bxor(x10, rrotate(x6  + x2,  14))
	x3  = bxor(x3,  rrotate(x15 + x11, 25)); x7  = bxor(x7,  rrotate(x3  + x15, 23))
	x11 = bxor(x11, rrotate(x7  + x3,  19)); x15 = bxor(x15, rrotate(x11 + x7,  14))
	x1  = bxor(x1,  rrotate(x0  + x3,  25)); x2  = bxor(x2,  rrotate(x1  + x0,  23))
	x3  = bxor(x3,  rrotate(x2  + x1,  19)); x0  = bxor(x0,  rrotate(x3  + x2,  14))
	x6  = bxor(x6,  rrotate(x5  + x4,  25)); x7  = bxor(x7,  rrotate(x6  + x5,  23))
	x4  = bxor(x4,  rrotate(x7  + x6,  19)); x5  = bxor(x5,  rrotate(x4  + x7,  14))
	x11 = bxor(x11, rrotate(x10 + x9,  25)); x8  = bxor(x8,  rrotate(x11 + x10, 23))
	x9  = bxor(x9,  rrotate(x8  + x11, 19)); x10 = bxor(x10, rrotate(x9  + x8,  14))
	x12 = bxor(x12, rrotate(x15 + x14, 25)); x13 = bxor(x13, rrotate(x12 + x15, 23))
	x14 = bxor(x14, rrotate(x13 + x12, 19)); x15 = bxor(x15, rrotate(x14 + x13, 14))

	bwriteu32(X, lastOffB,      band(p1  + x0,  MASK_32)); bwriteu32(X, lastOffB + 4,  band(p2  + x5,  MASK_32))
	bwriteu32(X, lastOffB + 8,  band(p3  + x10, MASK_32)); bwriteu32(X, lastOffB + 12, band(p4  + x15, MASK_32))
	bwriteu32(X, lastOffB + 16, band(p5  + x4,  MASK_32)); bwriteu32(X, lastOffB + 20, band(p6  + x9,  MASK_32))
	bwriteu32(X, lastOffB + 24, band(p7  + x14, MASK_32)); bwriteu32(X, lastOffB + 28, band(p8  + x3,  MASK_32))
	bwriteu32(X, lastOffB + 32, band(p9  + x8,  MASK_32)); bwriteu32(X, lastOffB + 36, band(p10 + x13, MASK_32))
	bwriteu32(X, lastOffB + 40, band(p11 + x2,  MASK_32)); bwriteu32(X, lastOffB + 44, band(p12 + x7,  MASK_32))
	bwriteu32(X, lastOffB + 48, band(p13 + x12, MASK_32)); bwriteu32(X, lastOffB + 52, band(p14 + x1,  MASK_32))
	bwriteu32(X, lastOffB + 56, band(p15 + x6,  MASK_32)); bwriteu32(X, lastOffB + 60, band(p16 + x11, MASK_32))
	return offS0, offS1, offS2, wByte
end

local function ypBlockmixPwxform10_r8(
	X: buffer, S: buffer, offS0: number, offS1: number, offS2: number, wByte: number
): (number, number, number, number)
	local p1  = breadu32(X, 960);  local p2  = breadu32(X, 964)
	local p3  = breadu32(X, 968);  local p4  = breadu32(X, 972)
	local p5  = breadu32(X, 976);  local p6  = breadu32(X, 980)
	local p7  = breadu32(X, 984);  local p8  = breadu32(X, 988)
	local p9  = breadu32(X, 992);  local p10 = breadu32(X, 996)
	local p11 = breadu32(X, 1000); local p12 = breadu32(X, 1004)
	local p13 = breadu32(X, 1008); local p14 = breadu32(X, 1012)
	local p15 = breadu32(X, 1016); local p16 = breadu32(X, 1020)

	for blk = 0, 15 do
		local bo = blk * 64
		p1  = bxor(p1,  breadu32(X, bo));      p2  = bxor(p2,  breadu32(X, bo + 4))
		p3  = bxor(p3,  breadu32(X, bo + 8));  p4  = bxor(p4,  breadu32(X, bo + 12))
		p5  = bxor(p5,  breadu32(X, bo + 16)); p6  = bxor(p6,  breadu32(X, bo + 20))
		p7  = bxor(p7,  breadu32(X, bo + 24)); p8  = bxor(p8,  breadu32(X, bo + 28))
		p9  = bxor(p9,  breadu32(X, bo + 32)); p10 = bxor(p10, breadu32(X, bo + 36))
		p11 = bxor(p11, breadu32(X, bo + 40)); p12 = bxor(p12, breadu32(X, bo + 44))
		p13 = bxor(p13, breadu32(X, bo + 48)); p14 = bxor(p14, breadu32(X, bo + 52))
		p15 = bxor(p15, breadu32(X, bo + 56)); p16 = bxor(p16, breadu32(X, bo + 60))

		local s0b, s1b, xh0, xh1, q0, q1, mhi, t, c, wOff

		s0b = offS0 + band(p1, MASK_15B); s1b = offS1 + band(p2, MASK_15B)
		xh0 = band(p2, MASK_16); xh1 = rshift(p2, 16)
		q0 = p1 * xh0; q1 = p1 * xh1; mhi = floor(q1 * INV_2E16)
		t = q0 + (q1 - mhi * TWO_16) * TWO_16 + breadu32(S, s0b); c = floor(t * INV_2E32)
		p1 = bxor(t - c * TWO_32, breadu32(S, s1b))
		p2 = bxor(band(mhi + c + breadu32(S, s0b + 4), MASK_32), breadu32(S, s1b + 4))
		xh0 = band(p4, MASK_16); xh1 = rshift(p4, 16)
		q0 = p3 * xh0; q1 = p3 * xh1; mhi = floor(q1 * INV_2E16)
		t = q0 + (q1 - mhi * TWO_16) * TWO_16 + breadu32(S, s0b + 8); c = floor(t * INV_2E32)
		p3 = bxor(t - c * TWO_32, breadu32(S, s1b + 8))
		p4 = bxor(band(mhi + c + breadu32(S, s0b + 12), MASK_32), breadu32(S, s1b + 12))
		wOff = offS0 + wByte
		bwriteu32(S, wOff, p1); bwriteu32(S, wOff + 4, p2); bwriteu32(S, wOff + 8, p3); bwriteu32(S, wOff + 12, p4)

		s0b = offS0 + band(p5, MASK_15B); s1b = offS1 + band(p6, MASK_15B)
		xh0 = band(p6, MASK_16); xh1 = rshift(p6, 16)
		q0 = p5 * xh0; q1 = p5 * xh1; mhi = floor(q1 * INV_2E16)
		t = q0 + (q1 - mhi * TWO_16) * TWO_16 + breadu32(S, s0b); c = floor(t * INV_2E32)
		p5 = bxor(t - c * TWO_32, breadu32(S, s1b))
		p6 = bxor(band(mhi + c + breadu32(S, s0b + 4), MASK_32), breadu32(S, s1b + 4))
		xh0 = band(p8, MASK_16); xh1 = rshift(p8, 16)
		q0 = p7 * xh0; q1 = p7 * xh1; mhi = floor(q1 * INV_2E16)
		t = q0 + (q1 - mhi * TWO_16) * TWO_16 + breadu32(S, s0b + 8); c = floor(t * INV_2E32)
		p7 = bxor(t - c * TWO_32, breadu32(S, s1b + 8))
		p8 = bxor(band(mhi + c + breadu32(S, s0b + 12), MASK_32), breadu32(S, s1b + 12))
		wOff = offS1 + wByte
		bwriteu32(S, wOff, p5); bwriteu32(S, wOff + 4, p6); bwriteu32(S, wOff + 8, p7); bwriteu32(S, wOff + 12, p8)
		wByte = wByte + 16

		s0b = offS0 + band(p9, MASK_15B); s1b = offS1 + band(p10, MASK_15B)
		xh0 = band(p10, MASK_16); xh1 = rshift(p10, 16)
		q0 = p9 * xh0; q1 = p9 * xh1; mhi = floor(q1 * INV_2E16)
		t = q0 + (q1 - mhi * TWO_16) * TWO_16 + breadu32(S, s0b); c = floor(t * INV_2E32)
		p9 = bxor(t - c * TWO_32, breadu32(S, s1b))
		p10 = bxor(band(mhi + c + breadu32(S, s0b + 4), MASK_32), breadu32(S, s1b + 4))
		xh0 = band(p12, MASK_16); xh1 = rshift(p12, 16)
		q0 = p11 * xh0; q1 = p11 * xh1; mhi = floor(q1 * INV_2E16)
		t = q0 + (q1 - mhi * TWO_16) * TWO_16 + breadu32(S, s0b + 8); c = floor(t * INV_2E32)
		p11 = bxor(t - c * TWO_32, breadu32(S, s1b + 8))
		p12 = bxor(band(mhi + c + breadu32(S, s0b + 12), MASK_32), breadu32(S, s1b + 12))
		wOff = offS0 + wByte
		bwriteu32(S, wOff, p9); bwriteu32(S, wOff + 4, p10); bwriteu32(S, wOff + 8, p11); bwriteu32(S, wOff + 12, p12)

		s0b = offS0 + band(p13, MASK_15B); s1b = offS1 + band(p14, MASK_15B)
		xh0 = band(p14, MASK_16); xh1 = rshift(p14, 16)
		q0 = p13 * xh0; q1 = p13 * xh1; mhi = floor(q1 * INV_2E16)
		t = q0 + (q1 - mhi * TWO_16) * TWO_16 + breadu32(S, s0b); c = floor(t * INV_2E32)
		p13 = bxor(t - c * TWO_32, breadu32(S, s1b))
		p14 = bxor(band(mhi + c + breadu32(S, s0b + 4), MASK_32), breadu32(S, s1b + 4))
		xh0 = band(p16, MASK_16); xh1 = rshift(p16, 16)
		q0 = p15 * xh0; q1 = p15 * xh1; mhi = floor(q1 * INV_2E16)
		t = q0 + (q1 - mhi * TWO_16) * TWO_16 + breadu32(S, s0b + 8); c = floor(t * INV_2E32)
		p15 = bxor(t - c * TWO_32, breadu32(S, s1b + 8))
		p16 = bxor(band(mhi + c + breadu32(S, s0b + 12), MASK_32), breadu32(S, s1b + 12))
		wOff = offS1 + wByte
		bwriteu32(S, wOff, p13); bwriteu32(S, wOff + 4, p14); bwriteu32(S, wOff + 8, p15); bwriteu32(S, wOff + 12, p16)
		wByte = wByte + 16

		for _ = 1, 2 do
			s0b = offS0 + band(p1, MASK_15B); s1b = offS1 + band(p2, MASK_15B)
			xh0 = band(p2, MASK_16); xh1 = rshift(p2, 16)
			q0 = p1 * xh0; q1 = p1 * xh1; mhi = floor(q1 * INV_2E16)
			t = q0 + (q1 - mhi * TWO_16) * TWO_16 + breadu32(S, s0b); c = floor(t * INV_2E32)
			p1 = bxor(t - c * TWO_32, breadu32(S, s1b))
			p2 = bxor(band(mhi + c + breadu32(S, s0b + 4), MASK_32), breadu32(S, s1b + 4))
			xh0 = band(p4, MASK_16); xh1 = rshift(p4, 16)
			q0 = p3 * xh0; q1 = p3 * xh1; mhi = floor(q1 * INV_2E16)
			t = q0 + (q1 - mhi * TWO_16) * TWO_16 + breadu32(S, s0b + 8); c = floor(t * INV_2E32)
			p3 = bxor(t - c * TWO_32, breadu32(S, s1b + 8))
			p4 = bxor(band(mhi + c + breadu32(S, s0b + 12), MASK_32), breadu32(S, s1b + 12))
			wOff = offS0 + wByte
			bwriteu32(S, wOff, p1); bwriteu32(S, wOff + 4, p2); bwriteu32(S, wOff + 8, p3); bwriteu32(S, wOff + 12, p4)

			s0b = offS0 + band(p5, MASK_15B); s1b = offS1 + band(p6, MASK_15B)
			xh0 = band(p6, MASK_16); xh1 = rshift(p6, 16)
			q0 = p5 * xh0; q1 = p5 * xh1; mhi = floor(q1 * INV_2E16)
			t = q0 + (q1 - mhi * TWO_16) * TWO_16 + breadu32(S, s0b); c = floor(t * INV_2E32)
			p5 = bxor(t - c * TWO_32, breadu32(S, s1b))
			p6 = bxor(band(mhi + c + breadu32(S, s0b + 4), MASK_32), breadu32(S, s1b + 4))
			xh0 = band(p8, MASK_16); xh1 = rshift(p8, 16)
			q0 = p7 * xh0; q1 = p7 * xh1; mhi = floor(q1 * INV_2E16)
			t = q0 + (q1 - mhi * TWO_16) * TWO_16 + breadu32(S, s0b + 8); c = floor(t * INV_2E32)
			p7 = bxor(t - c * TWO_32, breadu32(S, s1b + 8))
			p8 = bxor(band(mhi + c + breadu32(S, s0b + 12), MASK_32), breadu32(S, s1b + 12))
			wOff = offS1 + wByte
			bwriteu32(S, wOff, p5); bwriteu32(S, wOff + 4, p6); bwriteu32(S, wOff + 8, p7); bwriteu32(S, wOff + 12, p8)
			wByte = wByte + 16

			s0b = offS0 + band(p9, MASK_15B); s1b = offS1 + band(p10, MASK_15B)
			xh0 = band(p10, MASK_16); xh1 = rshift(p10, 16)
			q0 = p9 * xh0; q1 = p9 * xh1; mhi = floor(q1 * INV_2E16)
			t = q0 + (q1 - mhi * TWO_16) * TWO_16 + breadu32(S, s0b); c = floor(t * INV_2E32)
			p9 = bxor(t - c * TWO_32, breadu32(S, s1b))
			p10 = bxor(band(mhi + c + breadu32(S, s0b + 4), MASK_32), breadu32(S, s1b + 4))
			xh0 = band(p12, MASK_16); xh1 = rshift(p12, 16)
			q0 = p11 * xh0; q1 = p11 * xh1; mhi = floor(q1 * INV_2E16)
			t = q0 + (q1 - mhi * TWO_16) * TWO_16 + breadu32(S, s0b + 8); c = floor(t * INV_2E32)
			p11 = bxor(t - c * TWO_32, breadu32(S, s1b + 8))
			p12 = bxor(band(mhi + c + breadu32(S, s0b + 12), MASK_32), breadu32(S, s1b + 12))

			s0b = offS0 + band(p13, MASK_15B); s1b = offS1 + band(p14, MASK_15B)
			xh0 = band(p14, MASK_16); xh1 = rshift(p14, 16)
			q0 = p13 * xh0; q1 = p13 * xh1; mhi = floor(q1 * INV_2E16)
			t = q0 + (q1 - mhi * TWO_16) * TWO_16 + breadu32(S, s0b); c = floor(t * INV_2E32)
			p13 = bxor(t - c * TWO_32, breadu32(S, s1b))
			p14 = bxor(band(mhi + c + breadu32(S, s0b + 4), MASK_32), breadu32(S, s1b + 4))
			xh0 = band(p16, MASK_16); xh1 = rshift(p16, 16)
			q0 = p15 * xh0; q1 = p15 * xh1; mhi = floor(q1 * INV_2E16)
			t = q0 + (q1 - mhi * TWO_16) * TWO_16 + breadu32(S, s0b + 8); c = floor(t * INV_2E32)
			p15 = bxor(t - c * TWO_32, breadu32(S, s1b + 8))
			p16 = bxor(band(mhi + c + breadu32(S, s0b + 12), MASK_32), breadu32(S, s1b + 12))
		end

		offS0, offS1, offS2 = offS2, offS0, offS1
		wByte = band(wByte, S_MASK)
		if blk < 15 then
			bwriteu32(X, bo,      p1);  bwriteu32(X, bo + 4,  p2)
			bwriteu32(X, bo + 8,  p3);  bwriteu32(X, bo + 12, p4)
			bwriteu32(X, bo + 16, p5);  bwriteu32(X, bo + 20, p6)
			bwriteu32(X, bo + 24, p7);  bwriteu32(X, bo + 28, p8)
			bwriteu32(X, bo + 32, p9);  bwriteu32(X, bo + 36, p10)
			bwriteu32(X, bo + 40, p11); bwriteu32(X, bo + 44, p12)
			bwriteu32(X, bo + 48, p13); bwriteu32(X, bo + 52, p14)
			bwriteu32(X, bo + 56, p15); bwriteu32(X, bo + 60, p16)
		end
	end

	local x0, x1, x2, x3   = p1,  p14, p11, p8
	local x4, x5, x6, x7   = p5,  p2,  p15, p12
	local x8, x9, x10, x11 = p9,  p6,  p3,  p16
	local x12, x13, x14, x15 = p13, p10, p7, p4
	x4  = bxor(x4,  rrotate(x0  + x12, 25)); x8  = bxor(x8,  rrotate(x4  + x0,  23))
	x12 = bxor(x12, rrotate(x8  + x4,  19)); x0  = bxor(x0,  rrotate(x12 + x8,  14))
	x9  = bxor(x9,  rrotate(x5  + x1,  25)); x13 = bxor(x13, rrotate(x9  + x5,  23))
	x1  = bxor(x1,  rrotate(x13 + x9,  19)); x5  = bxor(x5,  rrotate(x1  + x13, 14))
	x14 = bxor(x14, rrotate(x10 + x6,  25)); x2  = bxor(x2,  rrotate(x14 + x10, 23))
	x6  = bxor(x6,  rrotate(x2  + x14, 19)); x10 = bxor(x10, rrotate(x6  + x2,  14))
	x3  = bxor(x3,  rrotate(x15 + x11, 25)); x7  = bxor(x7,  rrotate(x3  + x15, 23))
	x11 = bxor(x11, rrotate(x7  + x3,  19)); x15 = bxor(x15, rrotate(x11 + x7,  14))
	x1  = bxor(x1,  rrotate(x0  + x3,  25)); x2  = bxor(x2,  rrotate(x1  + x0,  23))
	x3  = bxor(x3,  rrotate(x2  + x1,  19)); x0  = bxor(x0,  rrotate(x3  + x2,  14))
	x6  = bxor(x6,  rrotate(x5  + x4,  25)); x7  = bxor(x7,  rrotate(x6  + x5,  23))
	x4  = bxor(x4,  rrotate(x7  + x6,  19)); x5  = bxor(x5,  rrotate(x4  + x7,  14))
	x11 = bxor(x11, rrotate(x10 + x9,  25)); x8  = bxor(x8,  rrotate(x11 + x10, 23))
	x9  = bxor(x9,  rrotate(x8  + x11, 19)); x10 = bxor(x10, rrotate(x9  + x8,  14))
	x12 = bxor(x12, rrotate(x15 + x14, 25)); x13 = bxor(x13, rrotate(x12 + x15, 23))
	x14 = bxor(x14, rrotate(x13 + x12, 19)); x15 = bxor(x15, rrotate(x14 + x13, 14))

	bwriteu32(X, 960,  band(p1  + x0,  MASK_32)); bwriteu32(X, 964,  band(p2  + x5,  MASK_32))
	bwriteu32(X, 968,  band(p3  + x10, MASK_32)); bwriteu32(X, 972,  band(p4  + x15, MASK_32))
	bwriteu32(X, 976,  band(p5  + x4,  MASK_32)); bwriteu32(X, 980,  band(p6  + x9,  MASK_32))
	bwriteu32(X, 984,  band(p7  + x14, MASK_32)); bwriteu32(X, 988,  band(p8  + x3,  MASK_32))
	bwriteu32(X, 992,  band(p9  + x8,  MASK_32)); bwriteu32(X, 996,  band(p10 + x13, MASK_32))
	bwriteu32(X, 1000, band(p11 + x2,  MASK_32)); bwriteu32(X, 1004, band(p12 + x7,  MASK_32))
	bwriteu32(X, 1008, band(p13 + x12, MASK_32)); bwriteu32(X, 1012, band(p14 + x1,  MASK_32))
	bwriteu32(X, 1016, band(p15 + x6,  MASK_32)); bwriteu32(X, 1020, band(p16 + x11, MASK_32))
	return offS0, offS1, offS2, wByte
end

local function runPhase2Slice(S: buffer, X1: buffer, ypStep: number, stepEnd: number, pow2: number, mask: number): (number, number)
	for step = ypStep, stepEnd do
		while (pow2 * 2) <= step do
			pow2 = pow2 * 2
			mask = pow2 - 1
		end
		bcopy(S, step * 128, X1, 0, 128)
		if step > 1 then
			local jb = (band(breadu32(X1, 64), mask) + (step - pow2)) * 128
			for m = 0, 96, 32 do
				local sOff = jb + m
				bwriteu32(X1, m,      bxor(breadu32(X1, m),      breadu32(S, sOff)))
				bwriteu32(X1, m + 4,  bxor(breadu32(X1, m + 4),  breadu32(S, sOff + 4)))
				bwriteu32(X1, m + 8,  bxor(breadu32(X1, m + 8),  breadu32(S, sOff + 8)))
				bwriteu32(X1, m + 12, bxor(breadu32(X1, m + 12), breadu32(S, sOff + 12)))
				bwriteu32(X1, m + 16, bxor(breadu32(X1, m + 16), breadu32(S, sOff + 16)))
				bwriteu32(X1, m + 20, bxor(breadu32(X1, m + 20), breadu32(S, sOff + 20)))
				bwriteu32(X1, m + 24, bxor(breadu32(X1, m + 24), breadu32(S, sOff + 24)))
				bwriteu32(X1, m + 28, bxor(breadu32(X1, m + 28), breadu32(S, sOff + 28)))
			end
		end

		local t1  = breadu32(X1, 64);  local t2  = breadu32(X1, 68);  local t3  = breadu32(X1, 72);  local t4  = breadu32(X1, 76)
		local t5  = breadu32(X1, 80);  local t6  = breadu32(X1, 84);  local t7  = breadu32(X1, 88);  local t8  = breadu32(X1, 92)
		local t9  = breadu32(X1, 96);  local t10 = breadu32(X1, 100); local t11 = breadu32(X1, 104); local t12 = breadu32(X1, 108)
		local t13 = breadu32(X1, 112); local t14 = breadu32(X1, 116); local t15 = breadu32(X1, 120); local t16 = breadu32(X1, 124)

		for blk = 0, 1 do
			local bo = blk * 64
			t1  = bxor(t1,  breadu32(X1, bo));      t2  = bxor(t2,  breadu32(X1, bo + 4))
			t3  = bxor(t3,  breadu32(X1, bo + 8));  t4  = bxor(t4,  breadu32(X1, bo + 12))
			t5  = bxor(t5,  breadu32(X1, bo + 16)); t6  = bxor(t6,  breadu32(X1, bo + 20))
			t7  = bxor(t7,  breadu32(X1, bo + 24)); t8  = bxor(t8,  breadu32(X1, bo + 28))
			t9  = bxor(t9,  breadu32(X1, bo + 32)); t10 = bxor(t10, breadu32(X1, bo + 36))
			t11 = bxor(t11, breadu32(X1, bo + 40)); t12 = bxor(t12, breadu32(X1, bo + 44))
			t13 = bxor(t13, breadu32(X1, bo + 48)); t14 = bxor(t14, breadu32(X1, bo + 52))
			t15 = bxor(t15, breadu32(X1, bo + 56)); t16 = bxor(t16, breadu32(X1, bo + 60))

			local x0, x1, x2, x3   = t1,  t14, t11, t8
			local x4, x5, x6, x7   = t5,  t2,  t15, t12
			local x8, x9, x10, x11 = t9,  t6,  t3,  t16
			local x12, x13, x14, x15 = t13, t10, t7, t4

			x4  = bxor(x4,  rrotate(x0  + x12, 25)); x8  = bxor(x8,  rrotate(x4  + x0,  23))
			x12 = bxor(x12, rrotate(x8  + x4,  19)); x0  = bxor(x0,  rrotate(x12 + x8,  14))
			x9  = bxor(x9,  rrotate(x5  + x1,  25)); x13 = bxor(x13, rrotate(x9  + x5,  23))
			x1  = bxor(x1,  rrotate(x13 + x9,  19)); x5  = bxor(x5,  rrotate(x1  + x13, 14))
			x14 = bxor(x14, rrotate(x10 + x6,  25)); x2  = bxor(x2,  rrotate(x14 + x10, 23))
			x6  = bxor(x6,  rrotate(x2  + x14, 19)); x10 = bxor(x10, rrotate(x6  + x2,  14))
			x3  = bxor(x3,  rrotate(x15 + x11, 25)); x7  = bxor(x7,  rrotate(x3  + x15, 23))
			x11 = bxor(x11, rrotate(x7  + x3,  19)); x15 = bxor(x15, rrotate(x11 + x7,  14))
			x1  = bxor(x1,  rrotate(x0  + x3,  25)); x2  = bxor(x2,  rrotate(x1  + x0,  23))
			x3  = bxor(x3,  rrotate(x2  + x1,  19)); x0  = bxor(x0,  rrotate(x3  + x2,  14))
			x6  = bxor(x6,  rrotate(x5  + x4,  25)); x7  = bxor(x7,  rrotate(x6  + x5,  23))
			x4  = bxor(x4,  rrotate(x7  + x6,  19)); x5  = bxor(x5,  rrotate(x4  + x7,  14))
			x11 = bxor(x11, rrotate(x10 + x9,  25)); x8  = bxor(x8,  rrotate(x11 + x10, 23))
			x9  = bxor(x9,  rrotate(x8  + x11, 19)); x10 = bxor(x10, rrotate(x9  + x8,  14))
			x12 = bxor(x12, rrotate(x15 + x14, 25)); x13 = bxor(x13, rrotate(x12 + x15, 23))
			x14 = bxor(x14, rrotate(x13 + x12, 19)); x15 = bxor(x15, rrotate(x14 + x13, 14))

			t1  = band(t1  + x0,  MASK_32); t2  = band(t2  + x5,  MASK_32)
			t3  = band(t3  + x10, MASK_32); t4  = band(t4  + x15, MASK_32)
			t5  = band(t5  + x4,  MASK_32); t6  = band(t6  + x9,  MASK_32)
			t7  = band(t7  + x14, MASK_32); t8  = band(t8  + x3,  MASK_32)
			t9  = band(t9  + x8,  MASK_32); t10 = band(t10 + x13, MASK_32)
			t11 = band(t11 + x2,  MASK_32); t12 = band(t12 + x7,  MASK_32)
			t13 = band(t13 + x12, MASK_32); t14 = band(t14 + x1,  MASK_32)
			t15 = band(t15 + x6,  MASK_32); t16 = band(t16 + x11, MASK_32)

			bwriteu32(X1, bo,      t1);  bwriteu32(X1, bo + 4,  t2)
			bwriteu32(X1, bo + 8,  t3);  bwriteu32(X1, bo + 12, t4)
			bwriteu32(X1, bo + 16, t5);  bwriteu32(X1, bo + 20, t6)
			bwriteu32(X1, bo + 24, t7);  bwriteu32(X1, bo + 28, t8)
			bwriteu32(X1, bo + 32, t9);  bwriteu32(X1, bo + 36, t10)
			bwriteu32(X1, bo + 40, t11); bwriteu32(X1, bo + 44, t12)
			bwriteu32(X1, bo + 48, t13); bwriteu32(X1, bo + 52, t14)
			bwriteu32(X1, bo + 56, t15); bwriteu32(X1, bo + 60, t16)
		end
	end
	return pow2, mask
end

local function runPhase3Slice(
	V: buffer, X: buffer, S: buffer, ypStep: number, stepEnd: number, pow2: number, mask: number,
	offS0: number, offS1: number, offS2: number, wByte: number
): (number, number, number, number, number, number)
	for step = ypStep, stepEnd do
		while (pow2 * 2) <= step do
			pow2 = pow2 * 2
			mask = pow2 - 1
		end
		bcopy(V, step * 1024, X, 0, 1024)
		if step > 1 then
			local jbase = (band(breadu32(X, 960), mask) + (step - pow2)) * 1024
			for m = 0, 992, 32 do
				local vb = jbase + m
				bwriteu32(X, m,      bxor(breadu32(X, m),      breadu32(V, vb)))
				bwriteu32(X, m + 4,  bxor(breadu32(X, m + 4),  breadu32(V, vb + 4)))
				bwriteu32(X, m + 8,  bxor(breadu32(X, m + 8),  breadu32(V, vb + 8)))
				bwriteu32(X, m + 12, bxor(breadu32(X, m + 12), breadu32(V, vb + 12)))
				bwriteu32(X, m + 16, bxor(breadu32(X, m + 16), breadu32(V, vb + 16)))
				bwriteu32(X, m + 20, bxor(breadu32(X, m + 20), breadu32(V, vb + 20)))
				bwriteu32(X, m + 24, bxor(breadu32(X, m + 24), breadu32(V, vb + 24)))
				bwriteu32(X, m + 28, bxor(breadu32(X, m + 28), breadu32(V, vb + 28)))
			end
		end
		offS0, offS1, offS2, wByte = ypBlockmixPwxform10_r8(X, S, offS0, offS1, offS2, wByte)
	end
	return pow2, mask, offS0, offS1, offS2, wByte
end

local function runPhase4Slice(
	V: buffer, X: buffer, S: buffer, ypStep: number, stepEnd: number,
	offS0: number, offS1: number, offS2: number, wByte: number
): (number, number, number, number)
	for _ = ypStep, stepEnd do
		local jbase = band(breadu32(X, 960), V_MASK) * 1024
		for m = 0, 992, 32 do
			local vb = jbase + m
			bwriteu32(X, m,      bxor(breadu32(X, m),      breadu32(V, vb)))
			bwriteu32(X, m + 4,  bxor(breadu32(X, m + 4),  breadu32(V, vb + 4)))
			bwriteu32(X, m + 8,  bxor(breadu32(X, m + 8),  breadu32(V, vb + 8)))
			bwriteu32(X, m + 12, bxor(breadu32(X, m + 12), breadu32(V, vb + 12)))
			bwriteu32(X, m + 16, bxor(breadu32(X, m + 16), breadu32(V, vb + 16)))
			bwriteu32(X, m + 20, bxor(breadu32(X, m + 20), breadu32(V, vb + 20)))
			bwriteu32(X, m + 24, bxor(breadu32(X, m + 24), breadu32(V, vb + 24)))
			bwriteu32(X, m + 28, bxor(breadu32(X, m + 28), breadu32(V, vb + 28)))
		end
		bcopy(V, jbase, X, 0, 1024)
		offS0, offS1, offS2, wByte = ypBlockmixPwxform10_r8(X, S, offS0, offS1, offS2, wByte)
	end
	return offS0, offS1, offS2, wByte
end

local function hexToBytes(hexStr: string): { number }?
	local clean = hexStr:gsub("[^0-9a-fA-F]", "")
	local len = #clean
	if len < 2 or (len % 2) ~= 0 then
		return nil
	end
	local out = table.create(len / 2, 0)
	local outIdx = 1
	for i = 1, len, 2 do
		out[outIdx] = tonumber(clean:sub(i, i + 1), 16) or 0
		outIdx = outIdx + 1
	end
	return out
end

local function buildTargetWordsLE(targetHex: string): { number }
	local words = table.create(8, MASK_32)
	local raw = hexToBytes(targetHex)
	local tBytes = table.create(32, 0xFF)
	if raw and #raw == 4 then
		for i = 1, 4 do tBytes[28 + i] = raw[i] end
	elseif raw and #raw == 8 then
		for i = 1, 8 do tBytes[24 + i] = raw[i] end
	elseif raw and #raw == 32 then
		for i = 1, 32 do tBytes[i] = raw[i] end
	end
	for i = 1, 8 do
		local o = (i - 1) * 4 + 1
		words[i] = bor(bor(tBytes[o], lshift(tBytes[o + 1], 8)), bor(lshift(tBytes[o + 2], 16), lshift(tBytes[o + 3], 24)))
	end
	return words
end

local function hashMeetsTargetLE(H: { number }, targetWords: { number }): boolean
	if HAS_BYTESWAP then
		for i = 8, 1, -1 do
			local hw = bit32.byteswap(H[i])
			local tw = targetWords[i]
			if hw < tw then return true elseif hw > tw then return false end
		end
	else
		for i = 8, 1, -1 do
			local hw = fallbackBswap32(H[i])
			local tw = targetWords[i]
			if hw < tw then return true elseif hw > tw then return false end
		end
	end
	return true
end

local function permuteBToX1(B: buffer, X1: buffer)
	for k = 0, 1 do
		local kb = k * 64
		bwriteu32(X1, kb,      breadu32(B, kb));      bwriteu32(X1, kb + 4,  breadu32(B, kb + 20))
		bwriteu32(X1, kb + 8,  breadu32(B, kb + 40)); bwriteu32(X1, kb + 12, breadu32(B, kb + 60))
		bwriteu32(X1, kb + 16, breadu32(B, kb + 16)); bwriteu32(X1, kb + 20, breadu32(B, kb + 36))
		bwriteu32(X1, kb + 24, breadu32(B, kb + 56)); bwriteu32(X1, kb + 28, breadu32(B, kb + 12))
		bwriteu32(X1, kb + 32, breadu32(B, kb + 32)); bwriteu32(X1, kb + 36, breadu32(B, kb + 52))
		bwriteu32(X1, kb + 40, breadu32(B, kb + 8));  bwriteu32(X1, kb + 44, breadu32(B, kb + 28))
		bwriteu32(X1, kb + 48, breadu32(B, kb + 48)); bwriteu32(X1, kb + 52, breadu32(B, kb + 4))
		bwriteu32(X1, kb + 56, breadu32(B, kb + 24)); bwriteu32(X1, kb + 60, breadu32(B, kb + 44))
	end
end

local function unpermuteX1ToB(X1: buffer, B: buffer)
	for k = 0, 1 do
		local kb = k * 64
		bwriteu32(B, kb,      breadu32(X1, kb));      bwriteu32(B, kb + 20, breadu32(X1, kb + 4))
		bwriteu32(B, kb + 40, breadu32(X1, kb + 8));  bwriteu32(B, kb + 60, breadu32(X1, kb + 12))
		bwriteu32(B, kb + 16, breadu32(X1, kb + 16)); bwriteu32(B, kb + 36, breadu32(X1, kb + 20))
		bwriteu32(B, kb + 56, breadu32(X1, kb + 24)); bwriteu32(B, kb + 12, breadu32(X1, kb + 28))
		bwriteu32(B, kb + 32, breadu32(X1, kb + 32)); bwriteu32(B, kb + 52, breadu32(X1, kb + 36))
		bwriteu32(B, kb + 8,  breadu32(X1, kb + 40)); bwriteu32(B, kb + 28, breadu32(X1, kb + 44))
		bwriteu32(B, kb + 48, breadu32(X1, kb + 48)); bwriteu32(B, kb + 4,  breadu32(X1, kb + 52))
		bwriteu32(B, kb + 24, breadu32(X1, kb + 56)); bwriteu32(B, kb + 44, breadu32(X1, kb + 60))
	end
end

local function permuteBToX16(B: buffer, X: buffer)
	for k = 0, 15 do
		local kb = k * 64
		bwriteu32(X, kb,      breadu32(B, kb));      bwriteu32(X, kb + 4,  breadu32(B, kb + 20))
		bwriteu32(X, kb + 8,  breadu32(B, kb + 40)); bwriteu32(X, kb + 12, breadu32(B, kb + 60))
		bwriteu32(X, kb + 16, breadu32(B, kb + 16)); bwriteu32(X, kb + 20, breadu32(B, kb + 36))
		bwriteu32(X, kb + 24, breadu32(B, kb + 56)); bwriteu32(X, kb + 28, breadu32(B, kb + 12))
		bwriteu32(X, kb + 32, breadu32(B, kb + 32)); bwriteu32(X, kb + 36, breadu32(B, kb + 52))
		bwriteu32(X, kb + 40, breadu32(B, kb + 8));  bwriteu32(X, kb + 44, breadu32(B, kb + 28))
		bwriteu32(X, kb + 48, breadu32(B, kb + 48)); bwriteu32(X, kb + 52, breadu32(B, kb + 4))
		bwriteu32(X, kb + 56, breadu32(B, kb + 24)); bwriteu32(X, kb + 60, breadu32(B, kb + 44))
	end
end

local function readBlock15KeyWords(X: buffer, out16: { number })
	if HAS_BYTESWAP then
		out16[1]  = bit32.byteswap(breadu32(X, 960));  out16[2]  = bit32.byteswap(breadu32(X, 1012))
		out16[3]  = bit32.byteswap(breadu32(X, 1000)); out16[4]  = bit32.byteswap(breadu32(X, 988))
		out16[5]  = bit32.byteswap(breadu32(X, 976));  out16[6]  = bit32.byteswap(breadu32(X, 964))
		out16[7]  = bit32.byteswap(breadu32(X, 1016)); out16[8]  = bit32.byteswap(breadu32(X, 1004))
		out16[9]  = bit32.byteswap(breadu32(X, 992));  out16[10] = bit32.byteswap(breadu32(X, 980))
		out16[11] = bit32.byteswap(breadu32(X, 968));  out16[12] = bit32.byteswap(breadu32(X, 1020))
		out16[13] = bit32.byteswap(breadu32(X, 1008)); out16[14] = bit32.byteswap(breadu32(X, 996))
		out16[15] = bit32.byteswap(breadu32(X, 984));  out16[16] = bit32.byteswap(breadu32(X, 972))
	else
		out16[1]  = fallbackBswap32(breadu32(X, 960));  out16[2]  = fallbackBswap32(breadu32(X, 1012))
		out16[3]  = fallbackBswap32(breadu32(X, 1000)); out16[4]  = fallbackBswap32(breadu32(X, 988))
		out16[5]  = fallbackBswap32(breadu32(X, 976));  out16[6]  = fallbackBswap32(breadu32(X, 964))
		out16[7]  = fallbackBswap32(breadu32(X, 1016)); out16[8]  = fallbackBswap32(breadu32(X, 1004))
		out16[9]  = fallbackBswap32(breadu32(X, 992));  out16[10] = fallbackBswap32(breadu32(X, 980))
		out16[11] = fallbackBswap32(breadu32(X, 968));  out16[12] = fallbackBswap32(breadu32(X, 1020))
		out16[13] = fallbackBswap32(breadu32(X, 1008)); out16[14] = fallbackBswap32(breadu32(X, 996))
		out16[15] = fallbackBswap32(breadu32(X, 984));  out16[16] = fallbackBswap32(breadu32(X, 972))
	end
end

local ypV  = bcreate(2097152 + 16)
local ypS  = bcreate(98304 + 16)
local ypB  = bcreate(1024 + 16)
local ypX  = bcreate(1024 + 16)
local ypX1 = bcreate(128 + 16)
local ypHdrWords = table.create(20, 0)
local ypHdrMidstate = table.create(8, 0)
local ypIpadMid = table.create(8, 0)
local ypOpadMid = table.create(8, 0)
local ypKeyWords = table.create(8, 0)
local ypKey64 = table.create(16, 0)
local ypHmacW = table.create(64, 0)
local ypWInner = table.create(64, 0)
ypWInner[2] = 0x80000000
ypWInner[16] = 544
local ypWOuter = table.create(64, 0)
ypWOuter[9] = 0x80000000
ypWOuter[16] = 768
local ypHmacH = table.create(8, 0)
local ypHmacH2 = table.create(8, 0)
local ypShaH = table.create(8, 0)
local targetWords = buildTargetWordsLE("")

local activeJobVer = -1
local activeLeaseId = -1
local activeBlob = ""
local activeJobId = ""
local cachedSlotIdx = 0
local nonce = 0
local nonceEnd = 0
local ypPhase = 0
local ypStep = 0
local ypWrapPow2 = 1
local ypWrapMask = 0
local offS0, offS1, offS2, wByte = 0, 32768, 65536, 0
local ypB0, ypB1, ypB2, ypB3 = 0, 0, 0, 0
local secPerYpStep = tonumber(st.initSecPerStep) or 0.00035
local secPerYpSalsa = tonumber(st.initSecPerSalsa) or 0.000012
local skipLeft = 0
local exhaustedSentLease = -1
local probeDoneLocal = false
local conn: RBXScriptConnection? = nil

local function prepareJob(jobId: string, blobHex: string, targetHex: string)
	activeJobId = jobId
	targetWords = buildTargetWordsLE(targetHex)
	local rawBytes = hexToBytes(blobHex)
	local headerBytes = table.create(80, 0)
	if rawBytes then
		local n = min(80, #rawBytes)
		for i = 1, n do headerBytes[i] = rawBytes[i] end
	end
	for wi = 1, 20 do
		local o = (wi - 1) * 4 + 1
		ypHdrWords[wi] = bor(bor(lshift(headerBytes[o], 24), lshift(headerBytes[o + 1], 16)), bor(lshift(headerBytes[o + 2], 8), headerBytes[o + 3]))
	end
	for i = 1, 8 do ypHdrMidstate[i] = IV_SHA256[i] end
	sha256CompressBlock(ypHdrMidstate, ypHdrWords, 1, ypHmacW)
	ypPhase = 0
	ypStep = 0
end

local function beginNonce(curNonce: number)
	ypB0 = band(curNonce, 0xFF)
	ypB1 = band(rshift(curNonce, 8), 0xFF)
	ypB2 = band(rshift(curNonce, 16), 0xFF)
	ypB3 = band(rshift(curNonce, 24), 0xFF)
	local nonceBE = bor(bor(lshift(ypB0, 24), lshift(ypB1, 16)), bor(lshift(ypB2, 8), ypB3))
	for i = 1, 8 do ypShaH[i] = ypHdrMidstate[i] end
	ypHmacW[1] = ypHdrWords[17]; ypHmacW[2] = ypHdrWords[18]; ypHmacW[3] = ypHdrWords[19]; ypHmacW[4] = nonceBE
	ypHmacW[5] = 0x80000000
	for i = 6, 15 do ypHmacW[i] = 0 end
	ypHmacW[16] = 640
	sha256CompressWords(ypShaH, ypHmacW)

	for i = 1, 8 do ypIpadMid[i] = IV_SHA256[i]; ypHmacW[i] = bxor(ypShaH[i], 0x36363636) end
	for i = 9, 16 do ypHmacW[i] = 0x36363636 end
	sha256CompressWords(ypIpadMid, ypHmacW)

	for i = 1, 8 do ypOpadMid[i] = IV_SHA256[i]; ypHmacW[i] = bxor(ypShaH[i], 0x5c5c5c5c) end
	for i = 9, 16 do ypHmacW[i] = 0x5c5c5c5c end
	sha256CompressWords(ypOpadMid, ypHmacW)
	ypStep = 1
	ypPhase = 1
end

local function finishNonce(): (string?, string?, string?)
	readBlock15KeyWords(ypX, ypKey64)
	for i = 1, 8 do ypHmacH[i] = IV_SHA256[i] end
	for i = 1, 16 do ypHmacW[i] = bxor(ypKey64[i], 0x36363636) end
	sha256CompressWords(ypHmacH, ypHmacW)
	for i = 1, 8 do ypWOuter[i] = ypKeyWords[i] end
	sha256CompressWords(ypHmacH, ypWOuter)

	for i = 1, 8 do ypHmacH2[i] = IV_SHA256[i] end
	for i = 1, 16 do ypHmacW[i] = bxor(ypKey64[i], 0x5c5c5c5c) end
	sha256CompressWords(ypHmacH2, ypHmacW)
	for i = 1, 8 do ypWOuter[i] = ypHmacH[i] end
	sha256CompressWords(ypHmacH2, ypWOuter)
	ypPhase = 0

	if hashMeetsTargetLE(ypHmacH2, targetWords) then
		return activeJobId, format("%02x%02x%02x%02x", ypB0, ypB1, ypB2, ypB3), format("%08x%08x%08x%08x%08x%08x%08x%08x", ypHmacH2[1], ypHmacH2[2], ypHmacH2[3], ypHmacH2[4], ypHmacH2[5], ypHmacH2[6], ypHmacH2[7], ypHmacH2[8])
	end
	return nil, nil, nil
end

local function shutdownWorker()
	if conn then
		conn:Disconnect()
		conn = nil
	end
	ypV = nil :: any
	ypS = nil :: any
	ypB = nil :: any
	ypX = nil :: any
	ypX1 = nil :: any
end

local function stepFrame()
	if st.runId ~= expectedRunId then
		shutdownWorker()
		return
	end

	local slotAssign = tonumber(st[workerSlotKey]) or 0
	if slotAssign < 0 then
		shutdownWorker()
		return
	end
	if slotAssign > 0 then
		cachedSlotIdx = slotAssign
	end

	-- 1-frame hardware concurrency probe across candidate Actors
	if st.probeMode == 1 and not probeDoneLocal and cachedSlotIdx > 0 then
		probeDoneLocal = true
		local pSteps = clamp(tonumber(st.probeSteps) or 32, 8, 256)
		for i = 0, 255 do
			bwriteu32(ypX, i * 4, bxor(0x517cc1b7 + i * 0x27d4eb2f, cachedSlotIdx * 0x9e3779b9))
		end
		for i = 0, 128 do
			bcopy(ypV, i * 1024, ypX, 0, 1024)
		end
		local tpStart = clock()
		runPhase3Slice(ypV, ypX, ypS, 0, pSteps - 1, 1, 0, 0, 32768, 65536, 0)
		local tpEnd = clock()
		local sk = tostring(cachedSlotIdx)
		st["pStart_" .. sk] = tpStart
		st["pEnd_" .. sk] = tpEnd
		st["pDone_" .. sk] = 1
		return
	end

	if st.active ~= 1 then
		if st.active == -1 then
			ypPhase = 0
		end
		return
	end

	local activeW = tonumber(st.activeWorkers) or 1
	if cachedSlotIdx <= 0 then
		return
	end
	-- If scaled down, finish any in-flight nonce cleanly then idle at 0 cost
	if ypPhase == 0 and cachedSlotIdx > activeW then
		return
	end

	local sliceBudgetSec = tonumber(st.sliceBudgetSec) or 0
	if sliceBudgetSec <= 0 then
		return
	end
	local fSkip = tonumber(st.frameSkip) or 0
	if skipLeft > 0 then
		skipLeft = skipLeft - 1
		return
	end
	skipLeft = fSkip

	local jobVer = tonumber(st.jobVer) or 0
	local leaseId = tonumber(st.leaseId) or 0
	if leaseId <= 0 or exhaustedSentLease == leaseId then
		return
	end

	local wantsSwitch = (jobVer ~= activeJobVer) or (leaseId ~= activeLeaseId)
	if wantsSwitch then
		local jobBlob = tostring(st.blob or "")
		if jobBlob == "" then
			return
		end
		local jobClean = (tonumber(st.cleanJobs) or 1) ~= 0
		if not (ypPhase > 0 and not jobClean and activeJobId ~= "") then
			if jobVer ~= activeJobVer or jobBlob ~= activeBlob then
				prepareJob(tostring(st.jobId or ""), jobBlob, tostring(st.target or ""))
				activeBlob = jobBlob
			end
			activeJobVer = jobVer
			activeLeaseId = leaseId

			local nStart = tonumber(st.nonceStart) or 0
			local nEnd = tonumber(st.nonceEnd) or (nStart + 5000000)
			local totalW = max(1, tonumber(st.totalWorkers) or 1)
			local span = max(1, nEnd - nStart + 1)
			nonce = nStart + floor((span * (cachedSlotIdx - 1)) / totalW)
			nonceEnd = (cachedSlotIdx == totalW) and nEnd or (nStart + floor((span * cachedSlotIdx) / totalW) - 1)
			ypPhase = 0
			ypStep = 0
		end
	end

	local nowT = clock()
	local deadline = nowT + sliceBudgetSec
	local sliceHashes = 0
	local sliceSteps = 0
	local stepWorkDone = 0
	local salsaWorkDone = 0
	local tStepPhase = 0
	local tSalsaPhase = 0
	local foundJob, foundNonce, foundRes = nil, nil, nil
	local hitExhausted = false

	while nowT < deadline do
		local remSec = deadline - nowT
		if ypPhase == 0 then
			if (tonumber(st.jobVer) or 0) ~= activeJobVer or (tonumber(st.leaseId) or 0) ~= activeLeaseId then
				break
			end
			if cachedSlotIdx > (tonumber(st.activeWorkers) or 1) then
				break
			end
			if nonce > nonceEnd then
				hitExhausted = true
				break
			end
			local curNonce = nonce
			nonce = nonce + 1
			beginNonce(curNonce)
			nowT = clock()
		elseif ypPhase == 1 then
			while ypStep <= 32 do
				local blkIdx = ypStep
				for i = 1, 8 do ypHmacH[i] = ypIpadMid[i] end
				ypWInner[1] = blkIdx
				sha256CompressWords(ypHmacH, ypWInner)
				for i = 1, 8 do ypHmacH2[i] = ypOpadMid[i]; ypWOuter[i] = ypHmacH[i] end
				sha256CompressWords(ypHmacH2, ypWOuter)
				if blkIdx == 1 then
					for i = 1, 8 do ypKeyWords[i] = ypHmacH2[i] end
				end
				local bOff = (blkIdx - 1) * 32
				if HAS_BYTESWAP then
					for i = 1, 8 do bwriteu32(ypB, bOff + (i - 1) * 4, bit32.byteswap(ypHmacH2[i])) end
				else
					for i = 1, 8 do bwriteu32(ypB, bOff + (i - 1) * 4, fallbackBswap32(ypHmacH2[i])) end
				end
				sliceSteps = sliceSteps + 1
				ypStep = blkIdx + 1
				if band(blkIdx, 7) == 0 then
					nowT = clock()
					if nowT >= deadline then break end
				end
			end
			if ypStep > 32 then
				permuteBToX1(ypB, ypX1)
				ypStep = 0; ypWrapPow2 = 1; ypWrapMask = 0; ypPhase = 2
				nowT = clock()
			end
		elseif ypPhase == 2 then
			local safeS = clamp(floor((remSec * 0.92) / max(secPerYpSalsa, 1e-6)), 2, 512)
			local sStepEnd = min(767, ypStep + safeS - 1)
			local ts0 = nowT
			ypWrapPow2, ypWrapMask = runPhase2Slice(ypS, ypX1, ypStep, sStepEnd, ypWrapPow2, ypWrapMask)
			local ts1 = clock()
			tSalsaPhase = tSalsaPhase + (ts1 - ts0)
			local doneS = (sStepEnd - ypStep + 1)
			sliceSteps = sliceSteps + doneS * 0.1
			salsaWorkDone = salsaWorkDone + doneS
			ypStep = sStepEnd + 1
			if ypStep >= 768 then
				unpermuteX1ToB(ypX1, ypB)
				permuteBToX16(ypB, ypX)
				offS0, offS1, offS2, wByte = 0, 32768, 65536, 0
				for k = 1, 7 do
					local dstB = k * 128
					bcopy(ypX, dstB, ypX, dstB - 128, 128)
					offS0, offS1, offS2, wByte = ypBlockmixPwxform10_r1(ypX, dstB, ypS, offS0, offS1, offS2, wByte)
				end
				ypStep = 0; ypWrapPow2 = 1; ypWrapMask = 0; ypPhase = 3
				nowT = clock()
			else
				nowT = ts1
			end
		elseif ypPhase == 3 then
			local safeN = clamp(floor((remSec * 0.92) / max(secPerYpStep, 1e-6)), 1, 256)
			local stepEnd = min(2047, ypStep + safeN - 1)
			local tp0 = nowT
			ypWrapPow2, ypWrapMask, offS0, offS1, offS2, wByte = runPhase3Slice(
				ypV, ypX, ypS, ypStep, stepEnd, ypWrapPow2, ypWrapMask, offS0, offS1, offS2, wByte
			)
			local tp1 = clock()
			tStepPhase = tStepPhase + (tp1 - tp0)
			nowT = tp1
			local doneN = (stepEnd - ypStep + 1)
			sliceSteps = sliceSteps + doneN
			stepWorkDone = stepWorkDone + doneN
			ypStep = stepEnd + 1
			if ypStep >= 2048 then ypStep = 0; ypPhase = 4 end
		elseif ypPhase == 4 then
			local safeN = clamp(floor((remSec * 0.92) / max(secPerYpStep, 1e-6)), 1, 256)
			local stepEnd = min(683, ypStep + safeN - 1)
			local tp0 = nowT
			offS0, offS1, offS2, wByte = runPhase4Slice(ypV, ypX, ypS, ypStep, stepEnd, offS0, offS1, offS2, wByte)
			local tp1 = clock()
			tStepPhase = tStepPhase + (tp1 - tp0)
			local doneN = (stepEnd - ypStep + 1)
			sliceSteps = sliceSteps + doneN
			stepWorkDone = stepWorkDone + doneN
			ypStep = stepEnd + 1
			if ypStep >= 684 then
				local sj, sn, sr = finishNonce()
				sliceHashes = sliceHashes + 1
				if sj and sn and sr then
					foundJob, foundNonce, foundRes = sj, sn, sr
					break
				end
				nowT = clock()
			else
				nowT = tp1
			end
		end
	end

	if stepWorkDone > 0 and tStepPhase > 0 then
		secPerYpStep = (secPerYpStep * 0.7) + ((tStepPhase / stepWorkDone) * 0.3)
	end
	if salsaWorkDone > 0 and tSalsaPhase > 0 then
		secPerYpSalsa = (secPerYpSalsa * 0.7) + ((tSalsaPhase / salsaWorkDone) * 0.3)
	end

	if sliceHashes > 0 then
		SharedTable.increment(st, "hashes", sliceHashes)
	end
	if sliceSteps > 0 then
		SharedTable.increment(st, "steps10", round(sliceSteps * 10))
	end
	if foundJob and foundNonce and foundRes then
		SharedTable.increment(st, "hits", 1)
		if commChannel then
			task.synchronize()
			commChannel:Fire("SHARE", foundJob, foundNonce, foundRes)
		end
	end
	if hitExhausted then
		exhaustedSentLease = activeLeaseId
		if commChannel then
			task.synchronize()
			commChannel:Fire("EXHAUSTED", activeLeaseId)
		end
	end
end

if commChannel then
	commChannel:Fire("READY", workerSlotKey)
end

local okPar, parConn = pcall(function()
	return RunService.Heartbeat:ConnectParallel(stepFrame)
end)
if okPar and parConn then
	conn = parConn
else
	task.spawn(function()
		while st.runId == expectedRunId do
			task.desynchronize()
			stepFrame()
			RunService.Heartbeat:Wait()
		end
	end)
end
]]

local sharedKey = "DS_TIDE_SHARED_" .. tostring(myRunId)
local commEvents: { any } = {}

local function tryBootParallelActors(profile: DeviceProfile): boolean
	if profile.availableActors <= 0 or type(getactors) ~= "function" or type(run_on_actor) ~= "function" or type(create_comm_channel) ~= "function" then
		return false
	end
	local okReg, SharedTableRegistry = pcall(game.GetService, game, "SharedTableRegistry")
	if type(SharedTable) ~= "table" or not okReg or not SharedTableRegistry then
		return false
	end

	local okActors, actors = pcall(getactors)
	if not okActors or type(actors) ~= "table" or #actors == 0 then
		return false
	end

	local desiredCores = clamp(profile.recommendedCores, CONFIG.MinCores, min(CONFIG.MaxCores, #actors))

	local initTable: { [string]: any } = {
		runId = myRunId,
		active = 0,
		probeMode = 0,
		probeSteps = 32,
		totalWorkers = 1,
		activeWorkers = 1,
		sliceBudgetSec = 0,
		frameSkip = 0,
		jobVer = 0,
		leaseId = 0,
		cleanJobs = 1,
		nonceStart = 0,
		nonceEnd = 0,
		jobId = "",
		blob = "",
		target = "",
		hashes = 0,
		steps10 = 0,
		hits = 0,
		initSecPerStep = profile.secPerStep,
		initSecPerSalsa = profile.secPerSalsa,
	}
	for k = 1, CONFIG.MaxCores do
		initTable["pStart_" .. tostring(k)] = 0
		initTable["pEnd_" .. tostring(k)] = 0
		initTable["pDone_" .. tostring(k)] = 0
	end
	for i = 1, #actors do
		if i <= 16 then
			initTable["slot_" .. tostring(i)] = 0
		end
	end

	local okSt, st = pcall(function()
		local tbl = SharedTable.new(initTable)
		SharedTableRegistry:SetSharedTable(sharedKey, tbl)
		return tbl
	end)
	if not okSt or not st then
		return false
	end

	local readySlots: { string } = {}
	local seenSlots: { [string]: boolean } = {}
	local conns: { RBXScriptConnection } = {}
	local readyWaitCo: thread? = nil
	local maxCandidates = min(#actors, 16)
	local actorIdx = 1

	local function launchNextBatch(targetReady: number)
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
					if not isActive() then
						return
					end
					if kind == "READY" then
						local sk = tostring(a or "")
						if sk ~= "" and not seenSlots[sk] then
							seenSlots[sk] = true
							table.insert(readySlots, sk)
							if #readySlots >= desiredCores and readyWaitCo and coroutine.status(readyWaitCo) == "suspended" then
								local co = readyWaitCo
								readyWaitCo = nil
								task.spawn(co)
							end
						end
					elseif kind == "SHARE" then
						if type(a) == "string" and type(b) == "string" and type(c) == "string" and #pendingShares < 16 then
							table.insert(pendingShares, { jobId = a, nonce = b, result = c })
							wakeNetwork()
						end
					elseif kind == "EXHAUSTED" then
						local lid = tonumber(a) or -1
						if currentJob and (currentJob.leaseId or 0) == lid then
							exhaustedLeaseId = lid
							needLease = true
							wakeNetwork()
						end
					end
				end)
				table.insert(conns, connObj)
				local okRun = pcall(run_on_actor, actor, ACTOR_WORKER_SOURCE, slotKey, sharedKey, myRunId, chId)
				if okRun then
					launched = launched + 1
				end
			end
		end
		return launched
	end

	-- Event-driven actor readiness wait (no 50ms polling loop)
	local launchedFirst = launchNextBatch(desiredCores)
	if launchedFirst == 0 then
		st.active = 0
		st.runId = -1
		for _, c in ipairs(conns) do pcall(function() c:Disconnect() end) end
		return false
	end

	if #readySlots < desiredCores then
		readyWaitCo = coroutine.running()
		local tOut = task.delay(0.35, function()
			if readyWaitCo and coroutine.status(readyWaitCo) == "suspended" then
				local co = readyWaitCo
				readyWaitCo = nil
				task.spawn(co)
			end
		end)
		coroutine.yield()
		readyWaitCo = nil
		pcall(task.cancel, tOut)
	end

	-- If any candidate actor was dead/unresponsive and more actors exist, probe next candidates up to desiredCores
	while #readySlots < desiredCores and actorIdx <= maxCandidates and isActive() do
		local more = launchNextBatch(desiredCores)
		if more == 0 then
			break
		end
		readyWaitCo = coroutine.running()
		local tOut = task.delay(0.25, function()
			if readyWaitCo and coroutine.status(readyWaitCo) == "suspended" then
				local co = readyWaitCo
				readyWaitCo = nil
				task.spawn(co)
			end
		end)
		coroutine.yield()
		readyWaitCo = nil
		pcall(task.cancel, tOut)
	end

	local readyCount = min(#readySlots, desiredCores)
	if readyCount <= 0 then
		st.active = 0
		st.runId = -1
		for _, c in ipairs(conns) do pcall(function() c:Disconnect() end) end
		return false
	end

	-- Assign slot indices 1..readyCount; shut down any extra late responders
	for idx, sk in ipairs(readySlots) do
		if idx <= readyCount then
			st[sk] = idx
		else
			st[sk] = -1
		end
	end

	-- Hardware parallel overlap probe (1 Heartbeat frame ~3ms) when >= 2 cores are candidates
	local finalCores = readyCount
	if readyCount >= 2 and isActive() then
		local pSteps = clamp(floor(0.0040 / max(profile.secPerStep, 1e-6)), 8, 256)
		st.probeSteps = pSteps
		st.probeMode = 1
		local probeDeadline = clock() + 0.18
		while isActive() and clock() < probeDeadline do
			RunService.Heartbeat:Wait()
			local doneCount = 0
			for k = 1, readyCount do
				if (tonumber(st["pDone_" .. tostring(k)]) or 0) == 1 then
					doneCount = doneCount + 1
				end
			end
			if doneCount >= readyCount then
				break
			end
		end
		st.probeMode = 0

		local minT = math.huge
		local maxT = 0
		local sumExec = 0
		local validSamples = 0
		for k = 1, readyCount do
			local sk = tostring(k)
			if (tonumber(st["pDone_" .. sk]) or 0) == 1 then
				local ts = tonumber(st["pStart_" .. sk]) or 0
				local te = tonumber(st["pEnd_" .. sk]) or 0
				if te > ts and ts > 0 then
					if ts < minT then minT = ts end
					if te > maxT then maxT = te end
					sumExec = sumExec + (te - ts)
					validSamples = validSamples + 1
				end
			end
		end

		if validSamples >= 2 and maxT > minT then
			local wallSpan = maxT - minT
			local effParallel = sumExec / max(wallSpan, 1e-6)
			-- Account for minor Roblox thread-wakeup stagger when classifying 1..4 real parallel cores
			local measuredCores = 1
			if effParallel >= 2.85 then
				measuredCores = 4
			elseif effParallel >= 2.15 then
				measuredCores = 3
			elseif effParallel >= 1.45 then
				measuredCores = 2
			end
			finalCores = clamp(measuredCores, CONFIG.MinCores, readyCount)
			debugLog(format(
				"Parallel probe: %d/%d actors wall=%.2fms sum=%.2fms effParallel=%.2fx -> activeCores=%d",
				validSamples, readyCount, wallSpan * 1000, sumExec * 1000, effParallel, finalCores
			))
		end

		-- Shut down & free RAM of any surplus actors beyond finalCores
		if finalCores < readyCount then
			for idx = finalCores + 1, readyCount do
				local sk = readySlots[idx]
				if sk then
					st[sk] = -1
				end
			end
		end
	end

	st.totalWorkers = finalCores
	st.activeWorkers = finalCores
	sharedState = st
	bootedWorkerCores = finalCores
	activeWorkerCores = finalCores
	parallelWorkerCount = finalCores
	parallelMode = true

	if getgenv then
		getgenv().SILENT_BRIDGE_STOP_ACTORS = function()
			pcall(function()
				st.active = 0
				st.runId = -1
			end)
			for _, c in ipairs(conns) do
				pcall(function() c:Disconnect() end)
			end
		end
	end
	debugLog("Parallel Luau active across " .. tostring(finalCores) .. " measured Actor core(s)")
	return true
end

-- ============================================================================
-- 1. Network Sync Loop (Starts Immediately at t=0; Delay ONLY on GitHub GET)
-- ============================================================================
task.spawn(function()
	if type(REQ_FUNC) ~= "function" then
		debugLog("No executor HTTP request function found")
		reportStartupOnce(false)
		return
	end

	local jobQuery = "/job?id=" .. HttpService:UrlEncode(deviceId) .. "&type=" .. HttpService:UrlEncode(deviceType)
	local quickRetryDone = false

	while isActive() do
		if not bridgeOnline then
			-- Re-GET GitHub only when its cooldown allows (or on first boot)
			local _, cfgChanged = fetchRemoteConfig(lastConfigFetchAt < 0)
			if cfgChanged then
				clockOffset = 0
				lastClockSyncAt = 0
				pendingShares = {}
			end

			local clockOk = (lastClockSyncAt > 0 and not cfgChanged) or syncBridgeClock()
			local ok, data = false, nil
			if clockOk then
				ok, data = httpCall("GET", jobQuery, nil)
				if not ok and lastClockSyncAt > 0 then
					-- Try fresh clock sync + immediate GET if cached clock drifted
					if syncBridgeClock() then
						ok, data = httpCall("GET", jobQuery, nil)
					end
				end
			end

			if ok and data then
				quickRetryDone = false
				reportStartupOnce(true)
				bridgeOnline = true
				poolOnline = (data.poolOnline == true)
				globalPaused = (data.globalPaused == true)

				local respPoolId = tostring(data.poolId or "")
				if respPoolId ~= "" and currentPoolId ~= "" and respPoolId ~= currentPoolId then
					pendingShares = {}
				end
				if respPoolId ~= "" then
					currentPoolId = respPoolId
				end

				if poolOnline and not globalPaused and type(data.job) == "table" and tostring(data.job.algo or ""):lower() == "yespowertide" then
					currentJob = data.job
					currentJobVersion = tonumber(data.job.version) or tonumber(data.jobVersion) or 0
					needLease = false
					exhaustedLeaseId = -1
				else
					currentJob = nil
					currentJobVersion = 0
					needLease = false
				end

				wakeMining()
			else
				reportStartupOnce(false)
				bridgeOnline = false
				poolOnline = false
				currentJob = nil
				currentJobVersion = 0
				needLease = false
				liveRateHps = 0
				wakeMining()

				if not quickRetryDone then
					-- 1 immediate zero-delay retry to recover instant network blips
					quickRetryDone = true
				else
					-- Wait ONLY for the GitHub Raw config refresh interval
					local elapsedSinceGh = clock() - lastConfigFetchAt
					local waitGh = clamp(CONFIG.RetryDelaySec - elapsedSinceGh, 0.5, CONFIG.RetryDelaySec)
					debugLog("Bridge unreachable -> waiting " .. format("%.1fs", waitGh) .. " for next GitHub GET...")
					waitNetEvent(waitGh)
				end
			end
		else
			if (clock() - lastClockSyncAt) > CONFIG.ClockResyncSec then
				syncBridgeClock()
			end

			local _, _, budgetPct, stateTag = getPlayableSchedule(currentFps)
			if globalPaused then
				stateTag = "G_PAUSE"
				budgetPct = 0
			elseif not poolOnline or not currentJob then
				if stateTag ~= "FPS_PAUSED" then
					stateTag = "WAIT_JOB"
					budgetPct = 0
				end
			end

			local hDelta = pendingHashes
			local hitDelta = pendingHits
			pendingHashes = 0
			pendingHits = 0

			local shareToSend = nil
			if #pendingShares > 0 then
				shareToSend = table.remove(pendingShares, 1)
			end

			local hasActiveJob = (currentJob ~= nil) and (not needLease) and ((currentJob.leaseId or 0) ~= exhaustedLeaseId)

			local bodyPayload = {
				deviceId = deviceId,
				type = deviceType,
				fps = floor(currentFps * 10) / 10,
				budgetPct = budgetPct,
				state = stateTag,
				rateHps = floor(liveRateHps * 1000 + 0.5) / 1000,
				hashesDelta = hDelta,
				hitsDelta = hitDelta,
				jobVersion = currentJobVersion,
				hasJob = hasActiveJob,
				needLease = needLease,
			}
			if shareToSend ~= nil then
				bodyPayload.share = shareToSend
			end

			local ok, data = httpCall("POST", "/submit", bodyPayload)

			if not ok or not data then
				pendingHashes = pendingHashes + hDelta
				pendingHits = pendingHits + hitDelta
				if shareToSend ~= nil and #pendingShares < 16 then
					table.insert(pendingShares, 1, shareToSend)
				end
				bridgeOnline = false
				poolOnline = false
				currentJob = nil
				currentJobVersion = 0
				liveRateHps = 0
				quickRetryDone = false
				wakeMining()
			else
				if shareToSend ~= nil and type(data.shareStatus) == "table" then
					debugLog("Share -> submitted=" .. tostring(data.shareStatus.submitted) .. " (" .. tostring(data.shareStatus.reason) .. ")")
				end

				poolOnline = (data.poolOnline == true)
				globalPaused = (data.globalPaused == true)
				local respPoolId = tostring(data.poolId or "")
				if respPoolId ~= "" and currentPoolId ~= "" and respPoolId ~= currentPoolId then
					currentJob = nil
					currentJobVersion = 0
					exhaustedLeaseId = -1
					pendingShares = {}
				end
				if respPoolId ~= "" then
					currentPoolId = respPoolId
				end

				if globalPaused or not poolOnline then
					currentJob = nil
					currentJobVersion = 0
					needLease = false
				elseif type(data.job) == "table" then
					if tostring(data.job.algo or ""):lower() == "yespowertide" then
						currentJob = data.job
						currentJobVersion = tonumber(data.job.version) or tonumber(data.jobVersion) or currentJobVersion
						needLease = false
						exhaustedLeaseId = -1
					else
						currentJob = nil
						currentJobVersion = 0
						needLease = false
					end
				end

				wakeMining()

				-- Zero-delay drain for queued shares; immediate lease loop or event-driven wait otherwise
				if #pendingShares > 0 and poolOnline and not globalPaused then
					-- Immediately loop to POST next pending share with 0 delay
				elseif needLease and poolOnline and not globalPaused then
					-- No artificial 1.5s sleep: yield 1 frame only so loop remains cooperative if pool has no job yet
					RunService.Heartbeat:Wait()
				elseif not currentJob and poolOnline and not globalPaused then
					waitNetEvent(min(1.0, CONFIG.HeartbeatSec))
				else
					waitNetEvent(CONFIG.HeartbeatSec)
				end
			end
		end
	end
end)

-- ============================================================================
-- 2. Main Tidecoin Mining Loop (Measure Device First -> 1..4 Calibrated Cores)
-- ============================================================================
task.spawn(function()
	local profile = measureDeviceProfile()
	if not isActive() then
		return
	end

	local hasActors = false
	if profile.availableActors > 0 then
		hasActors = tryBootParallelActors(profile)
	end

	if hasActors and sharedState then
		-- Release single-core benchmark buffers cleanly once parallel Actors own their own VMs
		profile.reusableBuffers = nil :: any

		local lastPollAt = clock()
		local lastHashes = 0
		local lastSteps10 = 0
		local lastHits = 0
		local pushedJobVer = -1
		local pushedLeaseId = -1
		local pushedBlob = ""

		while isActive() do
			local sliceBudgetSec, frameSkip = getPlayableSchedule(currentFps)
			local jobLeaseId = currentJob and (currentJob.leaseId or 0) or -1
			local canRun = bridgeOnline and poolOnline and (not globalPaused) and (sliceBudgetSec > 0) and (currentJob ~= nil) and (not needLease) and (jobLeaseId ~= exhaustedLeaseId)

			if canRun and currentJob then
				isMiningActive = true
				sharedState.activeWorkers = activeWorkerCores
				sharedState.active = 1
				sharedState.sliceBudgetSec = computeActorSlice(sliceBudgetSec, currentFps)
				sharedState.frameSkip = frameSkip

				local jobBlob = tostring(currentJob.blob or "")
				if currentJob.version ~= pushedJobVer or jobLeaseId ~= pushedLeaseId or jobBlob ~= pushedBlob then
					sharedState.jobVer = tonumber(currentJob.version) or 0
					sharedState.leaseId = jobLeaseId
					sharedState.cleanJobs = (currentJob.cleanJobs ~= false) and 1 or 0
					sharedState.nonceStart = tonumber(currentJob.nonceStart) or 0
					sharedState.nonceEnd = tonumber(currentJob.nonceEnd) or ((tonumber(currentJob.nonceStart) or 0) + 5000000)
					sharedState.jobId = tostring(currentJob.jobId or "")
					sharedState.blob = jobBlob
					sharedState.target = tostring(currentJob.target or "")
					pushedJobVer = currentJob.version
					pushedLeaseId = jobLeaseId
					pushedBlob = jobBlob
				end
			else
				isMiningActive = false
				sharedState.active = 0
				sharedState.sliceBudgetSec = 0
				if isPausedByFps or not bridgeOnline or not poolOnline or globalPaused then
					liveRateHps = 0
				end
			end

			local now = clock()
			local dtPoll = now - lastPollAt
			if dtPoll >= 0.30 then
				local curHashes = tonumber(sharedState.hashes) or 0
				local curSteps10 = tonumber(sharedState.steps10) or 0
				local curHits = tonumber(sharedState.hits) or 0
				local dHashes = max(0, curHashes - lastHashes)
				local dSteps = max(0, (curSteps10 - lastSteps10) / 10)
				local dHits = max(0, curHits - lastHits)
				lastHashes = curHashes
				lastSteps10 = curSteps10
				lastHits = curHits
				lastPollAt = now

				pendingHashes = pendingHashes + dHashes
				pendingHits = pendingHits + dHits
				if dSteps > 0 then
					local instRate = (dSteps / YP_TIDE_TOTAL_WEIGHT) / dtPoll
					liveRateHps = (liveRateHps <= 0) and instRate or ((liveRateHps * 0.85) + (instRate * 0.15))
				end
			end

			waitMineEvent(0.25)
		end

		if sharedState then
			sharedState.active = 0
			sharedState.runId = -1
		end
		return
	end

	-- Single-Core Native Engine (Reuses benchmark buffers & measured step/salsa timings!)
	bootedWorkerCores = 1
	activeWorkerCores = 1
	parallelWorkerCount = 1
	local engine = createTideWorkerEngine(function(jobId: string, nonceHex: string, resultHex: string)
		pendingHits = pendingHits + 1
		if jobId ~= "" and #pendingShares < 16 then
			table.insert(pendingShares, {
				jobId = jobId,
				nonce = nonceHex,
				result = resultHex,
			})
			wakeNetwork()
		end
	end, profile.reusableBuffers, profile.secPerStep, profile.secPerSalsa)

	local activeJobVer = -1
	local activeLeaseId = -1
	local activeBlob = ""
	local nonce = 0
	local nonceEnd = 0
	local lastCycleEndAt = clock()

	local function checkStopOnBoundary(): boolean
		if not currentJob or needLease then
			return true
		end
		local lid = currentJob.leaseId or 0
		if currentJob.version ~= activeJobVer or lid ~= activeLeaseId or tostring(currentJob.blob or "") ~= activeBlob then
			return true
		end
		return false
	end

	while isActive() do
		local sliceBudgetSec, frameSkip = getPlayableSchedule(currentFps)
		local jobLeaseId = currentJob and (currentJob.leaseId or 0) or -1
		if not bridgeOnline or not poolOnline or globalPaused or sliceBudgetSec <= 0 or not currentJob or needLease or jobLeaseId == exhaustedLeaseId then
			if not bridgeOnline or not poolOnline or not currentJob then
				engine.resetPhase()
			end
			isMiningActive = false
			if isPausedByFps or not bridgeOnline or not poolOnline or globalPaused then
				liveRateHps = 0
			end
			lastCycleEndAt = clock()
			waitMineEvent(0.25)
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
					activeJobVer = currentJob.version
					activeLeaseId = jobLeaseId
					nonce = tonumber(currentJob.nonceStart) or 0
					nonceEnd = tonumber(currentJob.nonceEnd) or (nonce + 5000000)
					engine.resetPhase()
				end
			end

			local nextNonce, sliceCount, sliceSteps, exhausted = engine.runSlice(
				sliceBudgetSec,
				nonce,
				nonceEnd,
				1,
				checkStopOnBoundary,
				isActive
			)
			nonce = nextNonce
			if exhausted then
				exhaustedLeaseId = activeLeaseId
				needLease = true
				wakeNetwork()
			end

			local nowEnd = clock()
			local cycleWall = max(nowEnd - lastCycleEndAt, 0.001)
			lastCycleEndAt = nowEnd
			pendingHashes = pendingHashes + sliceCount
			if sliceSteps > 0 then
				local instRate = (sliceSteps / YP_TIDE_TOTAL_WEIGHT) / cycleWall
				liveRateHps = (liveRateHps <= 0) and instRate or ((liveRateHps * 0.85) + (instRate * 0.15))
			end

			for _ = 0, frameSkip do
				if not isActive() then
					break
				end
				RunService.Heartbeat:Wait()
			end
		end
	end
end)

