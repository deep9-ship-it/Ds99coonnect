---BEGIN SCRIPT 1: TradingAlgorithm.luau---
--!optimize 2
-- ============================================================================
-- TradingAlgorithm.luau  [v8.0.0 — Script 1 of 2]
-- Upgrade of TradingAlgorithm v7:
--   • Live Condition-Based Buy/Sell/Cancel & Opportunity Grab Engine
--   • Exact-Price REACTIVE_FAST Mode (zero speculative guessing)
--   • STEADY_FAST Budget-Friendly Mode (affordable, steady & fast turnover)
--   • Cross-Grade Anomaly Detector (D/0 vs S/4 vs X/5) + Stale Market Aging
--   • Full Timestamped Microstructure, Trade Tape Inference & Demand Scoring
--   • TWAP/VWAP, Slope/Accel, MACD, Bollinger %B, Z-Score, RSI Hook, ER, ATR
--   • Avellaneda-Stoikov Skew, Fractional Kelly, Sortino/UCB1 & Self-Modifier
-- ============================================================================

local Algo = {}
Algo.VERSION = "8.0.0-TradingAlgorithm"

-- ============================================================================
-- 1. Official Rarity & Category System (Color-Coded)
-- ============================================================================
Algo.RARITY_LIST = { "DIVINE", "SECRET", "LIMITED", "MYTHIC", "LEGENDARY", "EPIC", "RARE", "COMMON", "VANITY" }
Algo.CATEGORY_LIST = { "GEAR", "PETS", "CHARMS", "SKINS", "UNITS", "ITEMS", "PASSES" }

Algo.RARITY_COLORS = {
	DIVINE    = Color3.fromRGB(255, 150, 220),
	SECRET    = Color3.fromRGB(210, 175, 255),
	LIMITED   = Color3.fromRGB(255, 98, 120),
	MYTHIC    = Color3.fromRGB(255, 118, 84),
	LEGENDARY = Color3.fromRGB(246, 198, 72),
	EPIC      = Color3.fromRGB(178, 108, 255),
	RARE      = Color3.fromRGB(88, 182, 255),
	COMMON    = Color3.fromRGB(198, 205, 218),
	VANITY    = Color3.fromRGB(110, 235, 190),
}

Algo.CATEGORY_COLORS = {
	GEAR   = Color3.fromRGB(246, 198, 72),
	PETS   = Color3.fromRGB(88, 182, 255),
	CHARMS = Color3.fromRGB(178, 108, 255),
	SKINS  = Color3.fromRGB(110, 235, 190),
	UNITS  = Color3.fromRGB(255, 118, 84),
	ITEMS  = Color3.fromRGB(220, 226, 240),
	PASSES = Color3.fromRGB(255, 150, 220),
}

function Algo.ResolveCategory(info: any): string
	if not info then return "ITEMS" end
	local t = info.Type
	if t == "gear" then return "GEAR"
	elseif t == "pet" then return "PETS"
	elseif t == "pskin" then return "CHARMS"
	elseif t == "fskin" then return "SKINS"
	elseif t == "unit" then return "UNITS"
	elseif t == "voucher" then return "PASSES"
	else return "ITEMS" end
end

function Algo.ResolveRarity(info: any, PetsMod: any, EquipMod: any, DefsMod: any, MetaMod: any): (string, Color3)
	if not info then return "COMMON", Algo.RARITY_COLORS.COMMON end
	local rName = nil
	if info.Type == "unit" and PetsMod and DefsMod then
		if PetsMod.LimitedStacks and PetsMod.LimitedStacks[info.Id] then
			rName = "MYTHIC"
		elseif type(DefsMod.RarityOf) == "function" then
			local ok, rObj = pcall(DefsMod.RarityOf, info.Id)
			if ok and type(rObj) == "table" and rObj.name then rName = string.upper(rObj.name) end
		end
	elseif info.Type == "gear" and EquipMod and MetaMod then
		local okD, def = pcall(EquipMod.Def, info.Id)
		if okD and type(def) == "table" and MetaMod.GearRarities and MetaMod.GearRarities[def.r] then
			rName = string.upper(MetaMod.GearRarities[def.r].name)
		end
	elseif info.Type == "pet" and PetsMod then
		local okD, def = pcall(PetsMod.Def, info.Id)
		if okD and type(def) == "table" and PetsMod.Rarities and PetsMod.Rarities[def.rarity] then
			rName = string.upper(PetsMod.Rarities[def.rarity].name)
		end
	elseif info.Type == "pskin" and PetsMod and PetsMod.Skins then
		local sk = PetsMod.Skins[info.Id]
		if sk and PetsMod.Rarities and PetsMod.Rarities[sk.r] then
			rName = string.upper(PetsMod.Rarities[sk.r].name)
		end
	elseif info.Type == "fskin" then
		rName = "VANITY"
	else
		local sk = info.StackKey
		if info.Type == "voucher" or sk == "beast" or sk == "winter_egg" or sk == "mtoken" then
			rName = "MYTHIC"
		elseif sk == "lootbag" or sk == "wbbag" or sk == "captoken" or sk == "ekey" or sk == "christmasCapsules" or sk == "aticket" then
			rName = "LEGENDARY"
		elseif sk == "scroll_l" or sk == "crest" or sk == "revive" then
			rName = "EPIC"
		elseif sk == "egg" or sk == "scroll_m" then
			rName = "RARE"
		end
	end
	if not rName or not Algo.RARITY_COLORS[rName] then
		local fc = info.FeeClass
		if fc == "divine" then rName = "DIVINE"
		elseif fc == "secret" then rName = "SECRET"
		elseif fc == "limited" then rName = "LIMITED"
		elseif fc == "mythic" then rName = "MYTHIC"
		else rName = "COMMON" end
	end
	return rName, Algo.RARITY_COLORS[rName] or Algo.RARITY_COLORS.COMMON
end

-- ============================================================================
-- 2. Hot High-Liquidity Keys & Online Valuation Priors
-- ============================================================================
Algo.HOT_KEYS = {
	["stack:ekey"] = true, ["stack:egg"] = true, ["stack:mtoken"] = true,
	["stack:beast"] = true, ["stack:wbbag"] = true, ["stack:lootbag"] = true,
	["stack:capsule"] = true, ["stack:christmasCapsules"] = true,
	["stack:aticket"] = true, ["stack:crest"] = true, ["stack:scroll_l"] = true,
	["voucher:drops"] = true, ["voucher:vip"] = true, ["voucher:bag"] = true,
	["voucher:speed"] = true, ["voucher:petbag"] = true,
	["voucher:autoskip"] = true, ["voucher:instantcrest"] = true,
}

Algo.ONLINE_REF = {
	["dark krampus charm"] = 450000000, ["hellfire fang"] = 292670000,
	["golden dragon cannon"] = 259370000, ["frost chimera"] = 162050000,
	["lance of the first"] = 149530000, ["wish dragon"] = 130100000,
	["heavenly dragon mantle"] = 121000000, ["cloud lotus throne"] = 90000000,
	["abyssal carapace"] = 75640000, ["beast's end scythe"] = 50250000,
	["soul king"] = 38500000, ["devilbreaker"] = 36920000,
	["absolute despair"] = 34600000, ["contract queen"] = 33710000,
	["mad clown scythe"] = 33300000, ["event horizon"] = 31070000,
	["thousand-hand fan"] = 28000000, ["2x drops voucher"] = 23090000,
	["eclipse scepter"] = 20000000, ["time emperor charm"] = 16680000,
	["blazing bat"] = 16430000, ["yule king skin"] = 16140000,
	["vip voucher"] = 15350000, ["bigger bag voucher"] = 15310000,
	["three-section staff"] = 13480000, ["aurora wolf"] = 12670000,
	["3x speed voucher"] = 12600000, ["judgment flail"] = 11950000,
	["more pet storage voucher"] = 11090000, ["ten-tails"] = 11010000,
	["frost lioness skin"] = 10820000, ["instant crest roll voucher"] = 9770000,
	["slime lord's katana"] = 9680000, ["dragon emperor robe"] = 9530000,
	["skip summon animation voucher"] = 8980000, ["mistletoe queen skin"] = 7570000,
	["yule lion skin"] = 7090000, ["pilot duck"] = 6920000,
	["cursed queen"] = 6520000, ["fused devil scythe"] = 6290000,
	["staff of seven jewels"] = 5700000, ["white cloak skin"] = 5310000,
	["crown of the black eclipse"] = 5100000, ["undying rose bulwark"] = 5100000,
	["light elf charm"] = 4350000, ["arsenal horror's maw"] = 4220000,
	["number one hero"] = 3990000, ["wind prodigy charm"] = 3680000,
	["frost devil skin"] = 3540000, ["sage cat"] = 3310000,
	["frost union skin"] = 3160000, ["boss toad"] = 3100000,
	["frost despair skin"] = 3040000, ["frost overlord skin"] = 2970000,
	["core plate"] = 2950000, ["final moon fang"] = 2890000,
	["green rookie charm"] = 2700000, ["night blade charm"] = 2700000,
	["crimson lioness"] = 2510000, ["cosmos shroud"] = 2370000,
	["charm capsule"] = 2350000, ["rose valkyrie charm"] = 2160000,
	["feather mask charm"] = 2130000, ["witch's hat"] = 2020000,
	["firework belle charm"] = 2020000, ["nutcracker knight skin"] = 1900000,
	["santa saw pup charm"] = 1870000, ["flame captain charm"] = 1850000,
	["silver kitsune tails charm"] = 1840000, ["sky cat"] = 1650000,
	["snow angel skin"] = 1510000, ["water princess charm"] = 1500000,
	["horned girl charm"] = 1450000, ["glacier leash"] = 1440000,
	["mantis blades charm"] = 1380000, ["hellmouth revolver"] = 1380000,
	["krampus hunter skin"] = 1280000, ["pink sniper charm"] = 1200000,
	["flower girl charm"] = 1190000, ["thousand hand halo"] = 1150000,
	["idol's crown"] = 1050000, ["crimson fate stone"] = 1000000,
	["crown of the void"] = 1000000, ["crown of thorns"] = 1000000,
	["hand of god charm"] = 1000000, ["skeleton knight gauntlet"] = 1000000,
	["skeleton knight shroud"] = 1000000, ["void mantle"] = 1000000,
	["sleigh doctor skin"] = 937671, ["nervous elf charm"] = 920000,
	["headphone girl charm"] = 800000, ["iron pompadour charm"] = 800000,
	["three-blade hunter charm"] = 800000, ["wire trickster charm"] = 800000,
	["high shaman crown"] = 792929, ["lanza del relampago"] = 723687,
	["fate-eater sword"] = 714542, ["hunter's book"] = 693053,
	["dragon knuckle"] = 656755, ["flame lord's helm"] = 651248,
	["six-tail slug"] = 594462, ["sun palm gauntlet"] = 553727,
	["magician's aces"] = 524535, ["cinder insect core"] = 522569,
	["glacier serpent"] = 493296, ["hero's mask"] = 487890,
	["wheel guardian"] = 476305, ["shukaku sand mantle"] = 453668,
	["mane of the beast"] = 428170, ["rose shield"] = 426809,
	["arsenal horror rifle"] = 415274, ["twin soul pendant"] = 385638,
	["sealing cube"] = 385466, ["thousand hands mantle"] = 365360,
	["frostfire bow"] = 354651, ["labyrinth cube"] = 348035,
	["emperor nova core"] = 344150, ["twin devil mantle"] = 338458,
	["black headband"] = 337448, ["reversal blade"] = 326269,
	["nine-tail chakra fox"] = 323912, ["kishin madness wrap"] = 283498,
	["twin devil claws"] = 281830, ["darkquake ring"] = 262965,
	["darkness pact mantle"] = 259766, ["arsenal horror heart"] = 244756,
	["hundred-hand gauntlet"] = 222222, ["blizzard owl"] = 200024,
	["frostbite katana"] = 193454, ["five-tail horse"] = 192763,
	["beast egg"] = 188518, ["holly commander charm"] = 179598,
	["sleigh deer"] = 179542, ["topknot agent charm"] = 177777,
	["world boss loot bag"] = 169689, ["guild loot bag"] = 136715,
	["mythic token"] = 102910, ["drift hare"] = 100235,
	["snowfang tiger"] = 85668, ["icebreaker ox"] = 80000,
	["frost mammoth"] = 50724, ["four-tail ape"] = 49394,
	["eight-tail ox"] = 39956, ["two-tail cat"] = 30313,
	["seven-tail beetle"] = 26858, ["pet egg"] = 25480,
	["nine-tailed fox"] = 25000, ["three-tail turtle"] = 21916,
	["monkey king"] = 21185, ["elemental key"] = 18211,
	["one-tail tanuki"] = 17882, ["candy horn fiend charm"] = 15428,
	["tinsel angel charm"] = 9767, ["stocking stray charm"] = 9585,
	["shark sledder charm"] = 9287, ["jingle princess charm"] = 3924,
	["snow day student charm"] = 3037, ["octo caroler charm"] = 2834,
	["mistletoe ghost charm"] = 2783, ["sky bison"] = 1000, ["storm wolf"] = 1000,
	["captain pig"] = 300, ["moon cat"] = 300, ["chainsaw pup"] = 100,
	["ninja hound"] = 100, ["snow pup"] = 100, ["twin-tail cat"] = 100, ["winged cat"] = 100,
}

function Algo.GetOnlinePrior(info: any): number
	if not info or type(info.Name) ~= "string" then return 0 end
	local low = info.Name:lower():gsub("%s+", " ")
	if Algo.ONLINE_REF[low] then return Algo.ONLINE_REF[low] end
	local stripped = low:gsub(" skin$", ""):gsub(" charm$", "")
	return Algo.ONLINE_REF[stripped] or Algo.ONLINE_REF[low .. " charm"] or Algo.ONLINE_REF[low .. " skin"] or 0
end

function Algo.IsHot(key: string, info: any?): boolean
	return Algo.HOT_KEYS[key] == true or (info ~= nil and Algo.HOT_KEYS[info.Key] == true)
end

-- ============================================================================
-- 3. Strategy Presets (Including REACTIVE_FAST & STEADY_FAST) + Self-Modifier
-- ============================================================================
Algo.MODE_ORDER = { "AUTO", "REACTIVE_FAST", "STEADY_FAST", "PROFIT", "SAFE", "SCALPER", "SNIPER" }

Algo.BASE_PRESETS = {
	SAFE = {
		bidDisc = 0.80, sellMult = 0.95, snipeMaxRatio = 0.82, undercutCushion = 0.08,
		minRoiPct = 14, tLiqMin = 75, maxStopLossPct = 4, bidTtlSec = 660,
		maxListed = 350, reserveSlot = 1, requireMarket = true, allowDualSide = false,
		gammaRisk = 0.45, exactOnly = false, steadyOnly = false, maxBudgetPct = 30,
	},
	REACTIVE_FAST = {
		-- Exact-price live taker/reactive mode: buys only profitable live Ask, sells at exact profitable Bid or live Ask
		bidDisc = 0.84, sellMult = 0.98, snipeMaxRatio = 0.87, undercutCushion = 0.04,
		minRoiPct = 7, tLiqMin = 24, maxStopLossPct = 6, bidTtlSec = 180,
		maxListed = 200000, reserveSlot = 0, requireMarket = false, allowDualSide = true,
		gammaRisk = 0.20, exactOnly = true, steadyOnly = false, maxBudgetPct = 40,
	},
	STEADY_FAST = {
		-- Affordable, high-demand, steady-volatility rapid compounding
		bidDisc = 0.82, sellMult = 0.96, snipeMaxRatio = 0.86, undercutCushion = 0.05,
		minRoiPct = 8, tLiqMin = 28, maxStopLossPct = 5, bidTtlSec = 240,
		maxListed = 150000, reserveSlot = 0, requireMarket = false, allowDualSide = true,
		gammaRisk = 0.26, exactOnly = false, steadyOnly = true, maxBudgetPct = 26,
	},
	PROFIT = {
		bidDisc = 0.77, sellMult = 1.02, snipeMaxRatio = 0.85, undercutCushion = 0.07,
		minRoiPct = 16, tLiqMin = 60, maxStopLossPct = 6, bidTtlSec = 420,
		maxListed = 1800, reserveSlot = 1, requireMarket = false, allowDualSide = false,
		gammaRisk = 0.30, exactOnly = false, steadyOnly = false, maxBudgetPct = 36,
	},
	SCALPER = {
		bidDisc = 0.85, sellMult = 0.95, snipeMaxRatio = 0.90, undercutCushion = 0.05,
		minRoiPct = 6, tLiqMin = 18, maxStopLossPct = 7, bidTtlSec = 150,
		maxListed = 250000, reserveSlot = 0, requireMarket = false, allowDualSide = true,
		gammaRisk = 0.18, exactOnly = false, steadyOnly = false, maxBudgetPct = 42,
	},
	SNIPER = {
		bidDisc = 0.74, sellMult = 0.98, snipeMaxRatio = 0.81, undercutCushion = 0.08,
		minRoiPct = 12, tLiqMin = 30, maxStopLossPct = 6, bidTtlSec = 240,
		maxListed = 12000, reserveSlot = 1, requireMarket = false, allowDualSide = false,
		gammaRisk = 0.28, exactOnly = true, steadyOnly = false, maxBudgetPct = 38,
	},
}

function Algo.GetEffectivePreset(modeName: string, learningDb: any?): any
	local base = Algo.BASE_PRESETS[modeName] or Algo.BASE_PRESETS.PROFIT
	local out = table.clone(base)
	local deltas = learningDb and learningDb.presetDeltas and learningDb.presetDeltas[modeName] or nil
	if type(deltas) == "table" then
		out.bidDisc = math.clamp(out.bidDisc + (tonumber(deltas.bidDisc) or 0), 0.68, 0.89)
		out.sellMult = math.clamp(out.sellMult + (tonumber(deltas.sellMult) or 0), 0.90, 1.08)
		out.undercutCushion = math.clamp(out.undercutCushion + (tonumber(deltas.undercutCushion) or 0), 0.03, 0.13)
		out.minRoiPct = math.clamp(out.minRoiPct + (tonumber(deltas.minRoiPct) or 0), 4, 30)
		out.tLiqMin = math.clamp(out.tLiqMin + (tonumber(deltas.tLiqMin) or 0), 10, 120)
		out.gammaRisk = math.clamp(out.gammaRisk + (tonumber(deltas.gammaRisk) or 0), 0.10, 0.75)
	end
	out.timeScale = (learningDb and tonumber(learningDb.timeCalibration)) or 1.0
	return out
end

function Algo.RecordHourlyLearning(learningDb: any, tsSec: number, net: number, holdSec: number)
	if type(learningDb) ~= "table" then return end
	if type(learningDb.hourStats) ~= "table" then learningDb.hourStats = {} end
	local hr = tostring(os.date("!*t", tsSec).hour)
	local hs = learningDb.hourStats[hr]
	if not hs then
		hs = { trades = 0, wins = 0, net = 0, emaHoldSec = holdSec }
		learningDb.hourStats[hr] = hs
	end
	hs.trades = hs.trades + 1
	if net >= 0 then hs.wins = hs.wins + 1 end
	hs.net = hs.net + net
	hs.emaHoldSec = hs.emaHoldSec * 0.75 + holdSec * 0.25
end

function Algo.GetHourlyLiquidityFactor(learningDb: any, tsSec: number?): number
	if type(learningDb) ~= "table" or type(learningDb.hourStats) ~= "table" then return 1.0 end
	local hr = tostring(os.date("!*t", tsSec or os.time()).hour)
	local hs = learningDb.hourStats[hr]
	if not hs or (hs.trades or 0) < 3 then return 1.0 end
	local wr = hs.wins / math.max(1, hs.trades)
	if wr >= 0.80 and hs.net > 0 then return 1.12
	elseif wr < 0.50 then return 0.85
	else return 1.0 end
end

function Algo.SelfModifyPresets(learningDb: any): { string }
	local changes = {}
	if type(learningDb) ~= "table" then return changes end
	local ledger = type(learningDb.ledger) == "table" and learningDb.ledger or {}
	if #ledger < 6 then return changes end

	if type(learningDb.presetDeltas) ~= "table" then learningDb.presetDeltas = {} end
	if type(learningDb.presetAuditLog) ~= "table" then learningDb.presetAuditLog = {} end

	local recentStart = math.max(1, #ledger - 11)
	local sumRatio, nRatio, byMode = 0, 0, {}

	for i = recentStart, #ledger do
		local tr = ledger[i]
		local m = tr.mode or "PROFIT"
		if not byMode[m] then byMode[m] = { w = 0, l = 0, reprice = 0 } end
		if (tr.net or 0) >= 0 then byMode[m].w = byMode[m].w + 1 else byMode[m].l = byMode[m].l + 1 end
		if tr.repriced then byMode[m].reprice = byMode[m].reprice + 1 end
		if (tr.predSellSec or 0) > 30 and (tr.holdSec or 0) > 10 then
			sumRatio = sumRatio + math.clamp(tr.holdSec / tr.predSellSec, 0.35, 3.0)
			nRatio = nRatio + 1
		end
	end

	if nRatio >= 4 then
		local avgErr = sumRatio / nRatio
		local prevScale = tonumber(learningDb.timeCalibration) or 1.0
		local nextScale = math.clamp(prevScale * 0.70 + avgErr * 0.30, 0.55, 2.20)
		if math.abs(nextScale - prevScale) >= 0.03 then
			learningDb.timeCalibration = math.floor(nextScale * 100 + 0.5) / 100
			changes[#changes + 1] = string.format("Time model calibrated %.2fx -> %.2fx", prevScale, learningDb.timeCalibration)
		end
	end

	for mName, ms in pairs(byMode) do
		local tot = ms.w + ms.l
		if tot >= 4 and Algo.BASE_PRESETS[mName] then
			if not learningDb.presetDeltas[mName] then learningDb.presetDeltas[mName] = {} end
			local d = learningDb.presetDeltas[mName]
			local wr = ms.w / tot
			local rep = ms.reprice / tot

			if wr < 0.62 then
				d.undercutCushion = math.clamp((d.undercutCushion or 0) + 0.01, -0.02, 0.05)
				d.bidDisc = math.clamp((d.bidDisc or 0) - 0.015, -0.08, 0.05)
				d.minRoiPct = math.clamp((d.minRoiPct or 0) + 2, -3, 8)
				d.gammaRisk = math.clamp((d.gammaRisk or 0) + 0.05, -0.10, 0.25)
				changes[#changes + 1] = string.format("%s WR %.0f%% -> raised cushion & lowered risk", mName, wr * 100)
			elseif wr >= 0.85 and rep <= 0.15 then
				d.bidDisc = math.clamp((d.bidDisc or 0) + 0.01, -0.08, 0.05)
				d.gammaRisk = math.clamp((d.gammaRisk or 0) - 0.03, -0.10, 0.25)
				changes[#changes + 1] = string.format("%s WR %.0f%% -> nudged Bid +1%% for fills", mName, wr * 100)
			end
			if rep > 0.30 then
				d.sellMult = math.clamp((d.sellMult or 0) - 0.015, -0.06, 0.03)
				changes[#changes + 1] = string.format("%s reprice %.0f%% -> trimmed Sell mult -1.5%%", mName, rep * 100)
			end
		end
	end

	local totalBids, totalBidFills = 0, 0
	for _, p in pairs(learningDb.itemPerf or {}) do
		totalBids = totalBids + (p.bidCount or 0)
		totalBidFills = totalBidFills + (p.bidFills or 0)
	end
	if totalBids >= 10 then
		local fillRate = totalBidFills / totalBids
		if fillRate < 0.32 then
			for _, mName in ipairs({ "PROFIT", "STEADY_FAST", "SCALPER" }) do
				if not learningDb.presetDeltas[mName] then learningDb.presetDeltas[mName] = {} end
				learningDb.presetDeltas[mName].bidDisc = math.clamp((learningDb.presetDeltas[mName].bidDisc or 0) + 0.015, -0.08, 0.06)
			end
			changes[#changes + 1] = string.format("Low Buy Fill Rate (%.0f%%) -> raised Bid +1.5%%", fillRate * 100)
		end
	end

	for _, c in ipairs(changes) do
		table.insert(learningDb.presetAuditLog, 1, { ts = os.time(), text = c })
	end
	while #learningDb.presetAuditLog > 40 do table.remove(learningDb.presetAuditLog) end
	return changes
end

-- ============================================================================
-- 4. Timestamped Microstructure, Trade Tape Inference & Demand Engine
-- ============================================================================
function Algo.IngestTimestampedSample(st: any, info: any, g: number, l: number, data: any, nowSec: number, rarity: string, category: string): { any }
	local inferredTrades = {}
	if type(st.samplesList) ~= "table" then st.samplesList = {} end
	if type(st.askHist) ~= "table" then st.askHist = {} end
	if type(st.mktHist) ~= "table" then st.mktHist = {} end
	if type(st.listedHist) ~= "table" then st.listedHist = {} end

	local ask = tonumber(data.Ask) or 0
	local bid = tonumber(data.Bid) or 0
	local mkt = tonumber(data.Market) or 0
	local rec = tonumber(data.Recent) or 0
	local gui = tonumber(data.Guide) or 0
	local listed = tonumber(data.Listed) or 0
	local forSale = tonumber(data.ForSale) or 0

	local prevListed = st.listed or 0
	local prevAsk = st.ask or 0
	local prevBid = st.bid or 0
	local prevRec = st.recent or 0
	local dtHr = (st.updatedAt and st.updatedAt > 0) and math.max((nowSec - st.updatedAt) / 3600, 1 / 3600) or 0.02

	if (st.samples or 0) > 0 then
		local unitsBought = 0
		if prevListed > listed and ask >= prevAsk then
			unitsBought = prevListed - listed
			local px = (rec > 0 and rec) or (prevAsk > 0 and prevAsk) or (mkt > 0 and mkt) or ask
			if px > 0 then
				inferredTrades[#inferredTrades + 1] = {
					ts = nowSec, key = info.Key, name = info.Name, rarity = rarity, category = category,
					g = g, l = l, units = unitsBought, price = px, gems = unitsBought * px,
					side = "BUYER_HIT_ASK",
				}
			end
		elseif rec > 0 and prevRec > 0 and rec ~= prevRec then
			unitsBought = 1
			local side = (prevBid > 0 and rec <= prevBid) and "SELLER_TO_BID" or "TRADE_PRINT"
			inferredTrades[#inferredTrades + 1] = {
				ts = nowSec, key = info.Key, name = info.Name, rarity = rarity, category = category,
				g = g, l = l, units = 1, price = rec, gems = rec, side = side,
			}
		elseif prevBid > 0 and (bid == 0 or bid < prevBid) and ask >= prevAsk then
			inferredTrades[#inferredTrades + 1] = {
				ts = nowSec, key = info.Key, name = info.Name, rarity = rarity, category = category,
				g = g, l = l, units = 1, price = prevBid, gems = prevBid, side = "SELLER_TO_BID",
			}
		end

		local moved = (#inferredTrades > 0 and 1.2 or 0) + ((ask > 0 and prevAsk > 0 and ask ~= prevAsk) and 0.9 or 0) + ((bid ~= prevBid) and 0.6 or 0) + ((listed ~= prevListed) and 0.6 or 0)
		st.churnPerHr = (st.churnPerHr or 0) * 0.70 + math.min(240, moved / dtHr) * 0.30
		local instUnitsHr = math.min(3000, unitsBought / dtHr)
		st.unitsBoughtPerHr = (st.unitsBoughtPerHr or 0) * 0.72 + instUnitsHr * 0.28

		local buyerHits, sellerDumps = 0, 0
		for _, tr in ipairs(inferredTrades) do
			if tr.side == "BUYER_HIT_ASK" then buyerHits = buyerHits + 1
			elseif tr.side == "SELLER_TO_BID" then sellerDumps = sellerDumps + 1 end
		end
		if buyerHits + sellerDumps > 0 then
			local instBP = (buyerHits / (buyerHits + sellerDumps)) * 100
			st.buyPressurePct = (st.buyPressurePct or 50) * 0.75 + instBP * 0.25
		end
	end

	st.samplesList[#st.samplesList + 1] = {
		t = nowSec, ask = ask, bid = bid, mkt = mkt, rec = rec, gui = gui, listed = listed, fs = forSale,
	}
	while #st.samplesList > 36 do table.remove(st.samplesList, 1) end

	if mkt > 0 then
		st.mktHist[#st.mktHist + 1] = mkt; while #st.mktHist > 24 do table.remove(st.mktHist, 1) end
		if (st.emaMarket or 0) > 0 then
			st.volPct = (st.volPct or 0) * 0.75 + (math.abs(mkt - st.emaMarket) / st.emaMarket * 100) * 0.25
			st.emaMarket = st.emaMarket * 0.70 + mkt * 0.30
		else st.emaMarket = mkt end
	end
	if ask > 0 then
		st.askHist[#st.askHist + 1] = ask; while #st.askHist > 24 do table.remove(st.askHist, 1) end
		st.emaAsk = ((st.emaAsk or 0) > 0) and (st.emaAsk * 0.70 + ask * 0.30) or ask
	end
	st.listedHist[#st.listedHist + 1] = listed; while #st.listedHist > 24 do table.remove(st.listedHist, 1) end

	st.ask = ask; st.bid = bid; st.listed = listed; st.forSale = forSale
	st.market = mkt; st.recent = rec; st.guide = gui
	st.rarity = rarity; st.category = category
	st.samples = (st.samples or 0) + 1
	if not st.firstSeenAt or st.firstSeenAt == 0 then st.firstSeenAt = nowSec end
	st.updatedAt = nowSec

	local refP = (mkt > 0 and mkt) or (rec > 0 and rec) or ask
	local uHr = st.unitsBoughtPerHr or 0
	local churn = st.churnPerHr or 0
	local bidTight = (bid > 0 and ask > 0) and math.clamp(bid / ask, 0, 1) or 0
	local hot = Algo.IsHot(info.Key, info)
	local dScore = math.clamp(
		math.min(35, churn * 1.6) + math.min(30, uHr * 0.8)
		+ (bid > 0 and (12 + bidTight * 13) or 0) + (mkt > 0 and rec > 0 and 10 or 0) + (hot and 12 or 0),
		0, 100
	)
	st.demandScore = math.floor(dScore + 0.5)
	st.gemVolPerHr = math.floor(uHr * refP)
	st.hoursSupply = (listed > 0) and (listed / math.max(0.15, uHr + churn * 0.25)) or 0
	if dScore >= 75 then st.demandLabel = "EXTREME"; st.demandCol = Color3.fromRGB(56, 232, 145)
	elseif dScore >= 52 then st.demandLabel = "HIGH"; st.demandCol = Color3.fromRGB(95, 215, 140)
	elseif dScore >= 30 then st.demandLabel = "MODERATE"; st.demandCol = Color3.fromRGB(246, 198, 72)
	elseif dScore >= 14 then st.demandLabel = "LOW"; st.demandCol = Color3.fromRGB(255, 148, 68)
	else st.demandLabel = "DEAD"; st.demandCol = Color3.fromRGB(240, 82, 92) end

	return inferredTrades
end

-- ============================================================================
-- 5. Quantitative Technical Indicators (TWAP, Slope, MACD, Z-Score, RSI, ER)
-- ============================================================================
local function calcEMA(arr: { number }, period: number): number
	if #arr == 0 then return 0 end
	local k = 2 / (period + 1); local e = arr[1]
	for i = 2, #arr do e = arr[i] * k + e * (1 - k) end
	return e
end

local function calcRSIAndPrev(arr: { number }, period: number): (number, number)
	if #arr < 3 then return 50, 50 end
	local function rAt(endIdx: number): number
		if endIdx < 3 then return 50 end
		local startIdx = math.max(2, endIdx - period + 1)
		local g, l = 0, 0
		for i = startIdx, endIdx do
			local d = arr[i] - arr[i - 1]
			if d > 0 then g = g + d else l = l - d end
		end
		if g + l == 0 then return 50 end
		if l == 0 then return 100 end
		return 100 - (100 / (1 + (g / l)))
	end
	return rAt(#arr), rAt(#arr - 1)
end

local function calcKaufmanER(arr: { number }, win: number): number
	if #arr < 3 then return 0.35 end
	local sIdx = math.max(1, #arr - win + 1)
	local netMove = math.abs(arr[#arr] - arr[sIdx])
	local pathSum = 0
	for i = sIdx + 1, #arr do pathSum = pathSum + math.abs(arr[i] - arr[i - 1]) end
	return (pathSum > 0) and math.clamp(netMove / pathSum, 0, 1) or 0.35
end

local function computeTimestampedDynamics(st: any, fairRef: number): (number, number, number)
	local sl = type(st.samplesList) == "table" and st.samplesList or {}
	local n = #sl
	if n < 2 then return fairRef, 0, 0 end

	local nowT = sl[n].t or os.time()
	local wSum, wValSum, pts = 0, 0, {}
	for i = 1, n do
		local s = sl[i]
		local sRec, sMkt, sAsk = tonumber(s.rec) or 0, tonumber(s.mkt) or 0, tonumber(s.ask) or 0
		local px = (sRec > 0 and sRec) or (sMkt > 0 and sMkt) or sAsk
		if px > 0 then
			local ageSec = math.max(0, nowT - (s.t or nowT))
			local decay = math.exp(-0.693 * (ageSec / 900))
			local volW = 1.0
			if i > 1 and (sl[i - 1].listed or 0) > (s.listed or 0) then
				volW = 1.0 + math.min(3.0, ((sl[i - 1].listed or 0) - (s.listed or 0)) * 0.25)
			end
			local w = decay * volW
			wSum = wSum + w; wValSum = wValSum + (px * w)
			pts[#pts + 1] = { t = (s.t or nowT) - (sl[1].t or nowT), p = px }
		end
	end
	local twapFair = (wSum > 0) and math.floor(wValSum / wSum) or fairRef
	local m = #pts
	if m < 3 then return twapFair, 0, 0 end

	local tMean, pMean = 0, 0
	for _, pt in ipairs(pts) do tMean = tMean + pt.t; pMean = pMean + pt.p end
	tMean = tMean / m; pMean = pMean / m
	local num, den = 0, 0
	for _, pt in ipairs(pts) do
		num = num + (pt.t - tMean) * (pt.p - pMean)
		den = den + (pt.t - tMean) ^ 2
	end
	local slopePctPerMin = (den > 0 and pMean > 0) and ((num / den) * 60 / pMean * 100) or 0
	local mid = math.floor(m / 2)
	local s1 = (pts[mid].t > pts[1].t and pts[1].p > 0) and ((pts[mid].p - pts[1].p) / pts[1].p * 100 / math.max(0.1, (pts[mid].t - pts[1].t) / 60)) or 0
	local s2 = (pts[m].t > pts[mid].t and pts[mid].p > 0) and ((pts[m].p - pts[mid].p) / pts[mid].p * 100 / math.max(0.1, (pts[m].t - pts[mid].t) / 60)) or 0
	return twapFair, slopePctPerMin, s2 - s1
end

function Algo.ComputeIndicators(st: any, fairRef: number): any
	fairRef = math.max(1, tonumber(fairRef) or 1)
	local ah = type(st.askHist) == "table" and st.askHist or {}
	local mh = type(st.mktHist) == "table" and st.mktHist or {}
	local lh = type(st.listedHist) == "table" and st.listedHist or {}
	local ask, bid, mkt, listed, forSale = st.ask or 0, st.bid or 0, st.market or 0, st.listed or 0, st.forSale or 0

	local priceSeries = (#ah >= 2) and ah or mh
	local ema3, ema8, ema10 = calcEMA(priceSeries, 3), calcEMA(priceSeries, 8), calcEMA(priceSeries, 10)
	local macdLine = ema3 - ema8
	local trend = (ema10 > 0) and ((ema3 > ema10 * 1.015 and "UP") or (ema3 < ema10 * 0.975 and "DOWN") or "FLAT") or "FLAT"
	local twapFair, slopePctMin, accelPctMin = computeTimestampedDynamics(st, fairRef)

	local mean, sumSq, n = 0, 0, #priceSeries
	if n > 0 then
		for _, v in ipairs(priceSeries) do mean = mean + v end
		mean = mean / n
		for _, v in ipairs(priceSeries) do sumSq = sumSq + (v - mean) ^ 2 end
	else mean = fairRef end
	local stdDev = (n >= 2) and math.sqrt(sumSq / n) or (fairRef * 0.05)
	if stdDev < 1 then stdDev = math.max(1, fairRef * 0.02) end

	local bbUp, bbLo = mean + 1.8 * stdDev, math.max(1, mean - 1.8 * stdDev)
	local refNow = (ask > 0) and ask or fairRef
	local pctB = (bbUp > bbLo) and math.clamp((refNow - bbLo) / (bbUp - bbLo), -0.2, 1.2) or 0.5
	local zScore = (refNow - mean) / stdDev
	local rsi, prevRsi = calcRSIAndPrev(priceSeries, 8)
	local rsiHookUp = (prevRsi <= 34 and rsi > prevRsi)
	local er = calcKaufmanER(priceSeries, 8)

	local atrSum, atrCnt = 0, 0
	for i = 2, n do
		if priceSeries[i - 1] > 0 then
			atrSum = atrSum + math.abs(priceSeries[i] - priceSeries[i - 1]) / priceSeries[i - 1]
			atrCnt = atrCnt + 1
		end
	end
	local atrPct = (atrCnt > 0) and (atrSum / atrCnt * 100) or (st.volPct or 4)

	local dropStreak = (#ah >= 3 and ah[#ah] < ah[#ah - 1] * 0.985 and ah[#ah - 1] <= ah[#ah - 2])
	local supplyRising = (#lh >= 2 and lh[#lh] > lh[#lh - 1])
	local isDropping = (dropStreak or (#ah >= 3 and ah[#ah] < ah[#ah - 2] * 0.90 and supplyRising)) and not rsiHookUp
	local bottomReversal = (zScore <= -1.2 or pctB <= 0.16) and (rsiHookUp or accelPctMin > 0.25)
	local squeeze = (#lh >= 3 and lh[1] >= 4 and listed <= lh[1] * 0.65 and #ah >= 2 and ah[#ah] >= ah[#ah - 1] * 1.06)

	local spreadPct = (ask > 0 and bid > 0) and ((ask - bid) / ask * 100) or 0
	local mktAskDiv = (mkt > 0 and ask > 0) and ((mkt - ask) / mkt * 100) or 0
	local gradeShare = (forSale > 0) and (listed / forSale) or 1.0
	local weightedMid = (ask > 0 and bid > 0) and math.floor(bid + (ask - bid) * (listed > 25 and 0.38 or 0.55)) or twapFair

	local plainSummary = string.format(
		"Demand:%s(%d) | Z:%.1f RSI:%d | Slope:%.1f%%/m | %s",
		st.demandLabel or "?", st.demandScore or 0, zScore, math.floor(rsi), slopePctMin,
		bottomReversal and "BOTTOM HOOK" or (squeeze and "SQUEEZE" or trend)
	)

	return {
		ema3 = ema3, ema8 = ema8, ema10 = ema10, macdLine = macdLine, trend = trend,
		twapFair = twapFair, slopePctMin = slopePctMin, accelPctMin = accelPctMin,
		stdDev = stdDev, bbUp = bbUp, bbLo = bbLo, pctB = pctB, zScore = zScore,
		rsi = rsi, prevRsi = prevRsi, rsiHookUp = rsiHookUp, bottomReversal = bottomReversal,
		er = er, atrPct = atrPct, isDropping = isDropping, supplyRising = supplyRising, squeeze = squeeze,
		spreadPct = spreadPct, mktAskDiv = mktAskDiv, gradeShare = gradeShare,
		weightedMid = weightedMid, plainSummary = plainSummary,
	}
end

function Algo.ClassifyThought(st: any, ind: any, fairRef: number, hot: boolean, netOk: boolean): (string, Color3, string, boolean)
	local listed, ask, bid, churn = st.listed or 0, st.ask or 0, st.bid or 0, st.churnPerHr or 0
	if bid > 0 and ask > 0 and bid > ask and netOk then
		return "INSTANT WIN", Color3.fromRGB(56, 230, 140), "Top Buyer pays more than Cheapest Seller!", false
	elseif listed == 0 and ask == 0 then
		return "NO SUPPLIES", Color3.fromRGB(190, 130, 255), "Zero active listings — avoid buying blind", true
	elseif ind.squeeze then
		return "SUPPLY SQUEEZE", Color3.fromRGB(255, 212, 84), "Supply dropping fast while Ask climbs!", false
	elseif ind.bottomReversal then
		return "BOTTOM REVERSAL", Color3.fromRGB(56, 230, 165), "Oversold dip hooking upward — prime entry!", false
	elseif ind.isDropping or (ind.rsi < 28 and ind.slopePctMin < -1.0 and listed >= 12) then
		return "PRICE DROPPING", Color3.fromRGB(255, 148, 68), "Sellers are dumping cheaper — waiting for floor", true
	elseif ind.rsi > 78 and ind.pctB > 0.95 then
		return "OVERPRICED SPIKE", Color3.fromRGB(240, 92, 96), "Recent price spike (overbought) — skipping", true
	elseif ask > 0 and fairRef > 0 and (ask <= fairRef * 0.85 or ind.zScore <= -1.35) and not ind.isDropping then
		return "CHEAP DEAL", Color3.fromRGB(72, 220, 140), "Below verified market / TWAP range", false
	elseif (hot or churn >= 8 or (st.demandScore or 0) >= 52) and ind.atrPct <= 9.5 and netOk then
		return "HOT & STEADY", Color3.fromRGB(90, 215, 145), "High steady demand & smooth flips", false
	elseif (hot or churn >= 5) and ind.atrPct > 9.5 then
		return "FAST • SWINGING", Color3.fromRGB(255, 206, 74), "Moves fast with wider price swings", false
	elseif listed > 0 and listed <= 14 and churn < 5 and (st.demandScore or 0) >= 20 then
		return "RARE • SLOW SELL", Color3.fromRGB(95, 175, 255), "Scarce supply; bigger margin, slower hold", false
	else
		return "OVERSUPPLIED", Color3.fromRGB(240, 92, 96), "Oversupplied or stagnant demand — avoided", true
	end
end

function Algo.AvoidRoundWall(price: number, isBuy: boolean): number
	if price < 2000 then return price end
	local mag = 10 ^ math.max(2, math.floor(math.log10(price)) - 1)
	if (price % mag) == 0 then
		return isBuy and (price + math.max(1, math.floor(mag * 0.01))) or (price - 1)
	end
	return price
end

-- ============================================================================
-- 6. Sector Pulse, Cross-Grade Bonus & Focused Map Selection
-- ============================================================================
function Algo.AggregateMarketPulse(marketStats: { [string]: any }, allCells: { any }): any
	local byRarity, byCategory = {}, {}
	for _, r in ipairs(Algo.RARITY_LIST) do
		byRarity[r] = { count = 0, demandSum = 0, avgDemand = 0, churnSum = 0, unitsHr = 0, bestScore = 0 }
	end
	for _, c in ipairs(Algo.CATEGORY_LIST) do
		byCategory[c] = { count = 0, demandSum = 0, avgDemand = 0, churnSum = 0, unitsHr = 0, bestScore = 0 }
	end

	local totalDemand, totalCells, totalUnitsHr, bpSum, bpCnt = 0, 0, 0, 0, 0
	for _, st in pairs(marketStats or {}) do
		local r, cat = st.rarity or "COMMON", st.category or "ITEMS"
		local d, ch, u = st.demandScore or 0, st.churnPerHr or 0, st.unitsBoughtPerHr or 0
		totalDemand += d; totalCells += 1; totalUnitsHr += u
		if st.buyPressurePct then bpSum += st.buyPressurePct; bpCnt += 1 end
		if byRarity[r] then byRarity[r].count += 1; byRarity[r].demandSum += d; byRarity[r].churnSum += ch; byRarity[r].unitsHr += u end
		if byCategory[cat] then byCategory[cat].count += 1; byCategory[cat].demandSum += d; byCategory[cat].churnSum += ch; byCategory[cat].unitsHr += u end
	end

	for _, cell in ipairs(allCells or {}) do
		if byRarity[cell.rarity] and cell.scorePerHr > byRarity[cell.rarity].bestScore then byRarity[cell.rarity].bestScore = cell.scorePerHr end
		if byCategory[cell.category] and cell.scorePerHr > byCategory[cell.category].bestScore then byCategory[cell.category].bestScore = cell.scorePerHr end
	end

	local hotRarity, hotRVal = "LEGENDARY", -1
	for r, data in pairs(byRarity) do
		data.avgDemand = (data.count > 0) and (data.demandSum / data.count) or 0
		if data.avgDemand > hotRVal and data.count > 0 then hotRVal = data.avgDemand; hotRarity = r end
	end
	local hotCat, hotCVal = "ITEMS", -1
	for c, data in pairs(byCategory) do
		data.avgDemand = (data.count > 0) and (data.demandSum / data.count) or 0
		if data.avgDemand > hotCVal and data.count > 0 then hotCVal = data.avgDemand; hotCat = c end
	end

	return {
		byRarity = byRarity, byCategory = byCategory,
		hottestRarity = hotRarity, hottestCategory = hotCat,
		avgDemand = (totalCells > 0) and math.floor(totalDemand / totalCells) or 0,
		totalUnitsHr = math.floor(totalUnitsHr),
		globalBuyPressure = (bpCnt > 0) and math.floor(bpSum / bpCnt) or 50,
	}
end

-- Selects ONLY items the bot is currently focused on (active trades + top targets)
function Algo.SelectFocusedMapCells(rankedOpps: { any }, allRows: { any }, activeOffers: { any }, maxCount: number?): { any }
	local cap = maxCount or 9
	local byTag, byKey = {}, {}
	for _, r in ipairs(allRows or {}) do
		byTag[r.tag] = r
		if not byKey[r.key] or r.scorePerHr > byKey[r.key].scorePerHr then byKey[r.key] = r end
	end

	local out, seen = {}, {}
	local function addCell(row: any, role: string)
		if not row or seen[row.tag] or #out >= cap then return end
		seen[row.tag] = true
		local copy = table.clone(row)
		copy.mapRole = role
		out[#out + 1] = copy
	end

	-- 1) Active positions currently being traded
	for _, off in ipairs(activeOffers or {}) do
		local row = byKey[off.ItemKey]
		if row then addCell(row, off.Side == "sell" and "HOLDING SELL" or "OPEN BUY") end
	end
	-- 2) Top live ranked targets
	for _, c in ipairs(rankedOpps or {}) do
		addCell(c, c.actionLabel or "TARGET")
		if #out >= cap then break end
	end
	return out
end

-- ============================================================================
-- 7. Adaptive Policy + Multi-Strategy Analyzer (Reactive Fast + Steady Fast)
-- ============================================================================
function Algo.ComputeAdaptivePolicy(pd: any, ex: any, memCfg: any, learningDb: any, marketPulse: any?): any
	memCfg = memCfg or {}
	local liquid = tonumber(pd and pd.gems) or 0
	local manualCap = tonumber(memCfg.manualGemBudget) or 0
	local effCap = (manualCap > 0) and math.min(liquid, manualCap) or liquid
	local slotCap = (ex and tonumber(ex.SlotCap)) or 3
	local slotsUsed = (ex and tonumber(ex.SlotsUsed)) or 0
	local freeSlots = math.max(0, slotCap - slotsUsed)

	local ledger = (learningDb and type(learningDb.ledger) == "table") and learningDb.ledger or {}
	local recentLosses = 0
	for i = math.max(1, #ledger - 4), #ledger do
		if ledger[i] and (ledger[i].net or 0) < 0 then recentLosses = recentLosses + 1 end
	end

	local rawMode = memCfg.mode or "AUTO"
	local resolvedMode = rawMode
	local globBP = (marketPulse and marketPulse.globalBuyPressure) or 50
	if rawMode == "AUTO" then
		if recentLosses >= 2 or effCap < 40000 then
			resolvedMode = "SAFE"
		elseif globBP >= 56 and slotCap <= 4 and effCap >= 40000 then
			resolvedMode = "REACTIVE_FAST"
		elseif slotCap <= 3 or freeSlots >= 2 then
			resolvedMode = "STEADY_FAST"
		else
			resolvedMode = "PROFIT"
		end
	end

	local preset = Algo.GetEffectivePreset(resolvedMode, learningDb)
	local allowHighFee = (effCap >= 500000)
	local reserveFloor = math.clamp(math.floor(effCap * 0.08), 2500, allowHighFee and 60000 or 20000)
	local maxPctPerSlot = preset.maxBudgetPct or math.clamp(math.floor(100 / math.max(2, slotCap)), 18, 42)
	if recentLosses >= 2 then maxPctPerSlot = math.min(maxPctPerSlot, 22) end

	local minRoi = preset.minRoiPct
	if freeSlots == slotCap and (resolvedMode == "REACTIVE_FAST" or resolvedMode == "STEADY_FAST" or resolvedMode == "SCALPER") then
		minRoi = math.max(5, minRoi - 1)
	elseif recentLosses >= 2 then
		minRoi = minRoi + 5
	end

	local slotPressure = math.clamp(slotsUsed / math.max(1, slotCap), 0, 1)
	local hrBoost = Algo.GetHourlyLiquidityFactor(learningDb, os.time())

	return {
		rawMode = rawMode, resolvedMode = resolvedMode, preset = preset,
		reserveFloor = reserveFloor, maxPctPerSlot = maxPctPerSlot, minRoiPct = minRoi,
		allowHighFee = allowHighFee, slotPressure = slotPressure, hourBoost = hrBoost,
		tLiqMin = (slotsUsed >= slotCap) and math.max(12, math.floor(preset.tLiqMin * 0.78)) or preset.tLiqMin,
		maxStopLossPct = preset.maxStopLossPct, sessionStopPct = 14,
		maxListed = preset.maxListed, bidDisc = preset.bidDisc,
		sellMult = preset.sellMult - (slotPressure * 0.03),
		snipeMaxRatio = preset.snipeMaxRatio, undercutCushion = preset.undercutCushion,
		bidTtlSec = preset.bidTtlSec, reserveSlot = preset.reserveSlot,
		requireMarket = preset.requireMarket, allowDualSide = preset.allowDualSide and slotCap >= 4,
		exactOnly = (preset.exactOnly == true) or (memCfg.exactFastOnly == true),
		steadyOnly = (preset.steadyOnly == true),
		avoidEmptyAndFlooded = (memCfg.avoidEmptyAndFlooded ~= false),
		allowOppGrab = (memCfg.allowOppGrab ~= false),
	}
end

local function computeKellyFraction(pWin: number, profitGems: number, riskGems: number, maxCapFrac: number): number
	local minFrac = math.min(0.10, maxCapFrac)
	if profitGems <= 0 or riskGems <= 0 then return math.min(0.14, maxCapFrac) end
	local b = profitGems / riskGems
	local fQuart = ((pWin * b - (1 - pWin)) / math.max(0.05, b)) * 0.35
	return math.clamp(fQuart, minFrac, maxCapFrac)
end

-- Exact-price live sell picker for REACTIVE_FAST and normal listings
function Algo.PickBestSellPrice(buyPrice: number, qty: number, info: any, st: any, ex: any?, ctx: any, pol: any, fallbackTarget: number, isInvSell: boolean?): (number?, string)
	local ask = st and (tonumber(st.ask) or 0) or 0
	local bid = st and (tonumber(st.bid) or 0) or 0
	local mkt = st and (tonumber(st.market) or 0) or 0

	-- 1) If a live buyer Bid already yields profitable net exit, take EXACT Bid immediately!
	if bid > 0 and ctx and ctx.calcNetProfit then
		local bidNet = ctx.calcNetProfit(buyPrice, bid, qty, info, ex)
		local roi = (buyPrice > 0) and (bidNet / math.max(1, buyPrice * qty) * 100) or 100
		if bidNet > 0 and (isInvSell or roi >= math.max(4, (pol and pol.minRoiPct or 8) * 0.70)) then
			return bid, "TAKE_EXACT_BID"
		end
	end

	-- 2) In exactOnly (REACTIVE_FAST), only list at exact live Ask / Market when profitable!
	if pol and pol.exactOnly and ctx and ctx.calcNetProfit then
		if ask > 0 then
			local askNet = ctx.calcNetProfit(buyPrice, ask, qty, info, ex)
			if isInvSell or askNet > 0 then return ask, "EXACT_ASK" end
		end
		if mkt > 0 then
			local mktNet = ctx.calcNetProfit(buyPrice, mkt, qty, info, ex)
			if isInvSell or mktNet > 0 then return mkt, "EXACT_MKT" end
		end
		return nil, "WAIT_PROFITABLE_PRICE"
	end

	return math.max(1, fallbackTarget), "LIST_TARGET"
end

function Algo.AnalyzeMarketCell(tag: string, st: any, ex: any?, pol: any, memCfg: any, learningDb: any, ctx: any): (any?, any?)
	if type(st) ~= "table" or type(st.key) ~= "string" then return nil, nil end
	local info = ctx.parseKey(st.key)
	if not info then return nil, nil end

	memCfg = memCfg or {}
	local ask = tonumber(st.ask) or 0
	local bid = tonumber(st.bid) or 0
	local mkt = tonumber(st.market) or 0
	local rec = tonumber(st.recent) or 0
	local gui = tonumber(st.guide) or 0
	local emaMkt = tonumber(st.emaMarket) or 0
	local listed = tonumber(st.listed) or 0
	local forSale = tonumber(st.forSale) or 0
	local demandScore = tonumber(st.demandScore) or 0
	local churnPerHr = tonumber(st.churnPerHr) or 0
	local unitsBoughtPerHr = tonumber(st.unitsBoughtPerHr) or 0
	local gemVolPerHr = tonumber(st.gemVolPerHr) or 0
	local hoursSupply = tonumber(st.hoursSupply) or 0
	local buyPressurePct = tonumber(st.buyPressurePct) or 50
	local gVal, lVal = tonumber(st.g) or 0, tonumber(st.l) or 0
	local staleAgeSec = math.max(0, os.time() - (tonumber(st.updatedAt) or os.time()))

	local rarity, rarCol = Algo.ResolveRarity(info, ctx.PetsMod, ctx.EquipMod, ctx.DefsMod, ctx.MetaMod)
	local category = Algo.ResolveCategory(info)
	local catCol = Algo.CATEGORY_COLORS[category] or Color3.fromRGB(220, 226, 240)
	local hot = Algo.IsHot(st.key, info)
	local onlineRef = Algo.GetOnlinePrior(info)
	local staticGuide = ctx.getStaticGuide and ctx.getStaticGuide(st.key) or 0
	local priorRef = (onlineRef > 0) and onlineRef or staticGuide
	local liveRef = (mkt > 0 and mkt) or (rec > 0 and rec) or (gui > 0 and gui) or (emaMkt > 0 and emaMkt) or 0
	local bGuide = ctx.getBatchGuide(st.key, info.Kind, gVal)
	local fairRef = (liveRef > 0) and liveRef or bGuide

	if fairRef <= 0 and info.Kind == "fungible" and priorRef > 0 then
		if ask > 0 and listed >= 25 then fairRef = math.min(ask, priorRef)
		elseif listed < 25 then fairRef = math.floor(priorRef * 0.70) end
	end
	if fairRef <= 0 and ask > 0 then fairRef = ask end

	local ind = Algo.ComputeIndicators(st, math.max(1, fairRef))
	local anchorFair = (ind.twapFair > 0 and liveRef > 0) and math.floor(0.60 * fairRef + 0.40 * ind.twapFair) or fairRef

	local perf = ctx.getPerf(st.key)
	local totalTrades = (perf.sellFills or 0) + (perf.sellLiqs or 0)
	local itemWR = ((perf.sellFills or 0) + 2.0) / (totalTrades + 3.5)
	local maxSlotCapFrac = (pol.maxPctPerSlot or 35) / 100
	local remLimit = ctx.getRemainingGroupLimit(info, ex)

	local sigma = math.clamp(ind.atrPct / 100, 0.02, 0.25)
	local gamma = (pol.preset and pol.preset.gammaRisk) or 0.30
	local timeScale = (pol.preset and pol.preset.timeScale) or 1.0
	local reservationPrice = math.max(1, math.floor(anchorFair - (pol.slotPressure or 0) * gamma * (sigma ^ 2) * anchorFair * 6))

	local function pickBundleQty(unitBuy: number, isInstant: boolean, allocFrac: number): number
		if info.Kind ~= "fungible" or info.FeeClass == "unit" or unitBuy <= 0 then return 1 end
		local maxSpend = math.max(1000, math.floor((ctx.usableBudget or 0) * allocFrac))
		local afford = math.max(1, math.floor(maxSpend / unitBuy))
		local liqCap = isInstant and math.max(1, math.min(3, math.floor(math.max(1, listed) * 0.1))) or math.max(1, math.min(25, math.floor(math.max(20, listed) * 0.05)))
		if st.key == "stack:ekey" and not isInstant then liqCap = math.min(25, math.max(1, remLimit)) end
		return math.clamp(math.min(afford, math.max(1, remLimit), liqCap), 1, 25)
	end

	local dispBuy = (ask > 0 and ask <= math.floor(anchorFair * 0.90)) and ask or math.max(1, math.floor(reservationPrice * pol.bidDisc))
	local dispSell = (ask > 1 and listed >= 25) and (ask - 1) or math.max(dispBuy + 1, math.floor(reservationPrice * pol.sellMult))
	local dispQty = pickBundleQty(dispBuy, false, maxSlotCapFrac)
	local dispNet, dispFee, dispTax = ctx.calcNetProfit(dispBuy, dispSell, dispQty, info, ex)
	local dispRoi = (dispBuy > 0) and (dispNet / math.max(1, dispBuy * dispQty) * 100) or 0
	local _, dispEstSec = ctx.estimateSellTime(st, perf, dispSell, math.max(1, anchorFair), hot, timeScale)
	local dispScoreHr = (dispNet > 0) and ((dispNet * (demandScore / 100 + 0.2)) / math.max(dispEstSec / 3600, 0.08)) or 0
	local thought, thoughtCol, thoughtDesc, blockSnipe = Algo.ClassifyThought(st, ind, anchorFair, hot, dispNet > 0)

	local marketRow = {
		tag = tag, key = st.key, name = info.Name, kind = info.Kind, feeClass = info.FeeClass,
		rarity = rarity, rarCol = rarCol, category = category, catCol = catCol,
		g = gVal, l = lVal, qty = dispQty, hot = hot,
		ask = ask, bid = bid, market = mkt, recent = rec, guide = gui,
		listed = listed, forSale = forSale, fairRef = anchorFair,
		demandScore = demandScore, demandLabel = st.demandLabel or "LOW", demandCol = st.demandCol or Color3.fromRGB(255, 148, 68),
		unitsBoughtPerHr = unitsBoughtPerHr, gemVolPerHr = gemVolPerHr,
		hoursSupply = hoursSupply, churnPerHr = churnPerHr, buyPressurePct = buyPressurePct,
		thought = thought, thoughtCol = thoughtCol, thoughtDesc = thoughtDesc, ind = ind,
		buyPrice = dispBuy, sellPrice = dispSell, netProfit = dispNet, fee = dispFee, tax = dispTax,
		roiPct = dispRoi, estCycleSec = dispEstSec, scorePerHr = dispScoreHr,
		updatedAt = st.updatedAt or 0, stale = (staleAgeSec > 5400),
	}

	-- Automated Execution Eligibility Gates
	if staleAgeSec > 5400 then return marketRow, nil end
	if memCfg.rarityAllowBuy and memCfg.rarityAllowBuy[rarity] == false then return marketRow, nil end
	if memCfg.categoryAllow and memCfg.categoryAllow[category] == false then return marketRow, nil end
	if not pol.allowHighFee and (info.FeeClass == "unit" or info.FeeClass == "divine") then return marketRow, nil end
	if remLimit <= 0 or os.time() < (perf.cooldownUntil or 0) then return marketRow, nil end
	if ask > 0 and priorRef > 0 and ask > (priorRef * 2.5) then return marketRow, nil end

	-- Strict Avoid No Supplies & Oversupplied Gate
	if pol.avoidEmptyAndFlooded and (listed == 0 or thought == "NO SUPPLIES" or thought == "OVERSUPPLIED") then
		return marketRow, nil
	end
	-- STEADY_FAST Filter: high steady demand & low swing volatility only
	if pol.steadyOnly and (demandScore < 45 or ind.atrPct > 10.5 or thought == "FAST • SWINGING" or thought == "RARE • SLOW SELL") then
		return marketRow, nil
	end

	local unitFee = ctx.getSellFee(info, 1, ex)
	local minPrice = math.max(unitFee * 4.5, (pol.resolvedMode == "SAFE") and 8000 or 4000)
	if anchorFair <= 0 or anchorFair < minPrice then return marketRow, nil end

	local hasDemandProof = (bid > 0) or (mkt > 0 and rec > 0) or (demandScore >= 35) or hot
	local totals = (learningDb and learningDb.totals) or {}
	local totalGlobal = math.max(2, (totals.wins or 0) + (totals.losses or 0))
	local ucbExplore = 1.0 + math.min(0.25, 0.12 * math.sqrt(math.log(totalGlobal + 2) / math.max(1, totalTrades)))
	local effMinRoi = hot and math.max(5.5, pol.minRoiPct - 4) or pol.minRoiPct
	local cushion = math.max(pol.undercutCushion, math.min(0.12, sigma * 0.95))
	local bpBoost = (buyPressurePct >= 60) and 1.14 or ((buyPressurePct <= 35) and 0.85 or 1.0)
	local hrBoost = pol.hourBoost or 1.0
	local bestCand: any = nil

	-- Strategy 1: Instant Cross-Book Arbitrage (Buy Exact Ask -> Sell Exact Bid)
	if ask > 0 and bid > ask and listed > 0 then
		local qty = pickBundleQty(ask, true, maxSlotCapFrac)
		local net, fee, tax = ctx.calcNetProfit(ask, bid, qty, info, ex)
		local roi = (net / math.max(1, ask * qty)) * 100
		if net > 0 and roi >= 2 then
			bestCand = table.clone(marketRow)
			bestCand.qty = qty; bestCand.action = "ARB"; bestCand.actionLabel = "INSTANT WIN"
			bestCand.buyPrice = ask; bestCand.sellPrice = bid
			bestCand.netProfit = net; bestCand.fee = fee; bestCand.tax = tax; bestCand.roiPct = roi
			bestCand.pFill = 0.98; bestCand.estCycleSec = 60
			bestCand.scorePerHr = (net * 0.98) / 0.04
			bestCand.maxAllowedSpend = math.max(1000, math.floor((ctx.usableBudget or 0) * maxSlotCapFrac))
			bestCand.isSlow = false
		end
	end

	-- Strategy 2: Exact-Price Live Supply Snipe (Primary in REACTIVE_FAST!)
	local snipeCeiling = math.max(math.floor(anchorFair * pol.snipeMaxRatio), math.floor(ind.bbLo * 1.02))
	if not blockSnipe and hasDemandProof and ask > 0 and listed > 0 and (ask <= snipeCeiling or ind.bottomReversal or ind.squeeze) then
		local targetMult = ind.squeeze and math.max(pol.sellMult, 1.04) or pol.sellMult
		local sellTarget = pol.exactOnly and math.floor(anchorFair) or Algo.AvoidRoundWall(math.floor(reservationPrice * targetMult), false)
		if bid > 0 then
			local bNet = ctx.calcNetProfit(ask, bid, 1, info, ex)
			if bNet > 0 and (bNet / ask * 100) >= effMinRoi then sellTarget = bid end
		end
		local unitNet = ctx.calcNetProfit(ask, sellTarget, 1, info, ex)
		local riskEst = math.max(1, math.floor(ask * math.max(0.04, sigma)))
		local kFrac = computeKellyFraction(itemWR, unitNet, riskEst, maxSlotCapFrac)
		if (perf.consecLoss or 0) == 1 then kFrac = kFrac * 0.5 end

		local qty = pickBundleQty(ask, true, kFrac)
		local net, fee, tax = ctx.calcNetProfit(ask, sellTarget, qty, info, ex)
		local cushionNet = ctx.calcNetProfit(ask, math.floor(sellTarget * (1 - cushion)), qty, info, ex)
		local roi = (net / math.max(1, ask * qty)) * 100

		if net > 0 and roi >= effMinRoi and cushionNet >= 0 then
			local pSell, estSellSec = ctx.estimateSellTime(st, perf, sellTarget, anchorFair, hot, timeScale)
			local ev = (net * pSell) - ((1 - pSell) * ask * qty * 0.04)
			if ev > 0 then
				local score = (ev / math.max(estSellSec / 3600, 0.06)) * (ind.squeeze and 1.25 or 1.0) * ucbExplore * bpBoost * hrBoost
				if not bestCand or score > bestCand.scorePerHr then
					bestCand = table.clone(marketRow)
					bestCand.qty = qty; bestCand.action = "SNIPE"; bestCand.actionLabel = ind.squeeze and "SQUEEZE BUY" or "EXACT ASK BUY"
					bestCand.buyPrice = ask; bestCand.sellPrice = sellTarget
					bestCand.netProfit = net; bestCand.fee = fee; bestCand.tax = tax; bestCand.roiPct = roi
					bestCand.pFill = pSell; bestCand.estCycleSec = estSellSec; bestCand.scorePerHr = score
					bestCand.maxAllowedSpend = math.max(1000, math.floor((ctx.usableBudget or 0) * kFrac))
					bestCand.isSlow = (estSellSec >= 2400)
				end
			end
		end
	end

	-- Strategy 3: Spread Buy Offer (Skipped in exactOnly / REACTIVE_FAST mode!)
	if not pol.exactOnly and hasDemandProof and (not pol.requireMarket or mkt > 0 or hot) then
		local exitRef = (ask > 1 and listed >= 25) and (ask - 1) or reservationPrice
		local exitSell = Algo.AvoidRoundWall((ask > 1) and math.min(ask - 1, math.floor(exitRef * pol.sellMult)) or math.floor(exitRef * pol.sellMult), false)
		local halfSpread = math.max(1 - pol.bidDisc, sigma * 1.15)
		if ind.er < 0.35 then halfSpread = math.max(0.11, halfSpread - 0.02) end
		if blockSnipe then halfSpread = math.max(halfSpread, 0.26) end

		local estBid = Algo.AvoidRoundWall(math.floor(exitSell * (1 - halfSpread)), true)
		if bid > 0 then estBid = math.max(estBid, bid + math.max(1, math.floor((exitSell - bid) * 0.02))) end
		if ask > 1 then estBid = math.min(estBid, ask - 1) end

		local unitNet = ctx.calcNetProfit(math.max(1, estBid), exitSell, 1, info, ex)
		local riskEst = math.max(1, math.floor(math.max(1, estBid) * math.max(0.05, sigma)))
		local kFrac = computeKellyFraction(itemWR, unitNet, riskEst, maxSlotCapFrac)
		if (perf.consecLoss or 0) == 1 then kFrac = kFrac * 0.5 end

		local qty = pickBundleQty(math.max(1, estBid), false, kFrac)
		local sellFeeQty = ctx.getSellFee(info, qty, ex)
		local maxSafeBid = math.floor(((exitSell * qty * (1 - ctx.getTaxRate(ex)) - sellFeeQty) / (1 + effMinRoi / 100)) / qty)
		local targetBid = math.min(estBid, maxSafeBid)

		if targetBid >= 1 and exitSell > targetBid then
			local net, fee, tax = ctx.calcNetProfit(targetBid, exitSell, qty, info, ex)
			local cushionNet = ctx.calcNetProfit(targetBid, math.floor(exitSell * (1 - cushion)), qty, info, ex)
			local roi = (net / math.max(1, targetBid * qty)) * 100
			if net > 0 and roi >= effMinRoi and cushionNet >= 0 then
				local pBid, estBidSec = ctx.estimateBidAccept(st, perf, targetBid, anchorFair, hot)
				local pSell, estSellSec = ctx.estimateSellTime(st, perf, exitSell, anchorFair, hot, timeScale)
				local totalSec = estBidSec + estSellSec
				local ev = (net * pBid * pSell) - ((1 - pSell) * targetBid * qty * 0.03)
				if ev > 0 then
					local score = (ev / math.max(totalSec / 3600, 0.08)) * ((bid > 0 and (bid / targetBid) >= 0.90) and 1.18 or 1.0) * ucbExplore * bpBoost * hrBoost
					if not bestCand or score > bestCand.scorePerHr then
						bestCand = table.clone(marketRow)
						bestCand.qty = qty; bestCand.action = "BID"; bestCand.actionLabel = "BUY OFFER"
						bestCand.buyPrice = targetBid; bestCand.sellPrice = exitSell
						bestCand.netProfit = net; bestCand.fee = fee; bestCand.tax = tax; bestCand.roiPct = roi
						bestCand.pFill = pBid * pSell; bestCand.estCycleSec = totalSec; bestCand.scorePerHr = score
						bestCand.maxAllowedSpend = math.max(1000, math.floor((ctx.usableBudget or 0) * kFrac))
						bestCand.isSlow = (totalSec >= 2700)
					end
				end
			end
		end
	end

	return marketRow, bestCand
end

-- ============================================================================
-- 8. Live Condition-Driven Active Slot Evaluator + Opportunity Grab
-- ============================================================================
-- Returns action: nil | "CANCEL_BUY" | "REPRICE_SELL" | "OPP_GRAB_CANCEL"
function Algo.EvaluateActivePosition(off: any, pos: any, st: any?, ex: any?, pol: any, topOpp: any?, slotsFull: boolean, nowMsec: number, ctx: any): (string?, number?, string?)
	if not off or (off.Status ~= "open" and off.Status ~= "pending") then return nil, nil, nil end
	local info = ctx.parseKey(off.ItemKey)
	if not info then return nil, nil, nil end

	local createdMs = (pos and pos.createdAtMs) or off.CreatedAtMs or nowMsec
	local inTradeSec = math.max(0, (nowMsec - createdMs) / 1000)
	local ask = st and (tonumber(st.ask) or 0) or 0
	local bid = st and (tonumber(st.bid) or 0) or 0
	local mkt = st and (tonumber(st.market) or 0) or 0
	local listed = st and (tonumber(st.listed) or 0) or 0
	local dScore = st and (tonumber(st.demandScore) or 35) or 35
	local fairRef = (mkt > 0 and mkt) or (ask > 0 and ask) or (pos and pos.targetSell) or off.Price

	if off.Side == "buy" and (off.Filled or 0) < (off.Qty or 1) and (off.ItemsBox or 0) == 0 and off.Status == "open" then
		-- 1) Live Market Deterioration Cancel
		if st and (st.samples or 0) >= 2 then
			local ind = Algo.ComputeIndicators(st, math.max(1, fairRef))
			local thought, _, _, bearish = Algo.ClassifyThought(st, ind, fairRef, Algo.IsHot(off.ItemKey, info), true)
			if bearish or (pol.avoidEmptyAndFlooded and (listed == 0 or thought == "OVERSUPPLIED")) then
				return "CANCEL_BUY", nil, "Market turned " .. thought
			end
			if bid > off.Price then
				local targetS = (pos and pos.targetSell) or fairRef
				local netIfMatch = ctx.calcNetProfit(bid + 1, targetS, 1, info, ex)
				if netIfMatch <= 0 and inTradeSec >= 45 then
					return "CANCEL_BUY", nil, "Outbid above profitable price"
				end
			end
		end
		-- 2) Live Opportunity Grab on unfilled Buy slot
		if slotsFull and topOpp and pol.allowOppGrab ~= false and inTradeSec >= 30 then
			local curScore = (pos and pos.predNet and pos.predSellSec) and (pos.predNet / math.max(pos.predSellSec / 3600, 0.1)) or 0
			if topOpp.key ~= off.ItemKey and topOpp.scorePerHr >= math.max(15000, curScore * 1.55) then
				return "OPP_GRAB_CANCEL", nil, "Opportunity Grab -> " .. topOpp.name
			end
		end
		-- 3) Max safety inactivity ceiling
		if inTradeSec >= (pol.bidTtlSec or 300) then
			return "CANCEL_BUY", nil, "Buy offer timed out"
		end
		return nil, nil, nil
	end

	-- Active Sell Offer Live Evaluation
	if off.Side == "sell" and off.Status == "open" and pos and pos.buyPrice ~= nil then
		local activeMs = pos.activeAtMs or off.ActiveAtMs or createdMs
		if nowMsec < activeMs then return nil, nil, nil end
		local activeSec = (nowMsec - activeMs) / 1000
		local qty = math.max(1, (off.Qty or 1) - (off.Filled or 0))

		-- 1) Instant Profitable Buyer Take! (Sell at exact buyer Bid when profitable)
		if bid > 0 and bid < off.Price then
			local bidNet = ctx.calcNetProfit(pos.buyPrice, bid, qty, info, ex)
			local roiBid = (pos.buyPrice > 0) and (bidNet / (pos.buyPrice * qty) * 100) or 100
			if pos.isInvSell or (bidNet > 0 and roiBid >= math.max(5, (pol.minRoiPct or 8) * 0.65)) then
				return "REPRICE_SELL", bid, "Taking profitable Buyer Bid @ " .. tostring(bid)
			end
		end

		-- 2) Live Undercut + Supply Pressure Reprice (only if actually undercut!)
		if ask > 0 and ask < off.Price and activeSec >= 45 then
			local ind = st and Algo.ComputeIndicators(st, math.max(1, fairRef)) or nil
			local pressured = (ind and ind.supplyRising) or dScore < 45 or activeSec >= 600
			if pressured then
				local stepPrice = pol.exactOnly and ask or (ask - 1)
				local netAtStep = ctx.calcNetProfit(pos.buyPrice, stepPrice, qty, info, ex)
				if pos.isInvSell or netAtStep > 0 then
					if stepPrice < off.Price and stepPrice >= 1 then
						return "REPRICE_SELL", stepPrice, "Live undercut match -> " .. tostring(stepPrice)
					end
				elseif activeSec >= (pol.tLiqMin or 30) * 45 then
					local be = math.ceil(((pos.buyPrice * qty) + ctx.getSellFee(info, qty, ex)) / (qty * (1 - ctx.getTaxRate(ex))))
					if be < off.Price and be >= 1 then
						return "REPRICE_SELL", be, "Break-Even step-down -> " .. tostring(be)
					end
				end
			end
		end

		-- 3) Opportunity Grab Exit when slots are full & high-ROI trade waiting
		if slotsFull and not pos.isInvSell and topOpp and pol.allowOppGrab ~= false and activeSec >= 300 and topOpp.key ~= off.ItemKey then
			local curEstRate = (pos.predNet and pos.predSellSec) and (pos.predNet / math.max(pos.predSellSec / 3600, 0.25)) or 0
			if topOpp.scorePerHr >= math.max(25000, curEstRate * 1.9) and bid > 0 then
				local stopFloor = math.floor(pos.buyPrice * (1 - (pol.maxStopLossPct or 6) / 100))
				if bid >= stopFloor and bid < off.Price then
					return "REPRICE_SELL", bid, "Opp Grab Exit -> " .. topOpp.name
				end
			end
		end
	end

	return nil, nil, nil
end

function Algo.EvaluateOpportunity(tag: string, st: any, ex: any?, pol: any, memCfg: any, learningDb: any, ctx: any): any?
	local _, cand = Algo.AnalyzeMarketCell(tag, st, ex, pol, memCfg, learningDb, ctx)
	return cand
end

return Algo

---END SCRIPT 1---
