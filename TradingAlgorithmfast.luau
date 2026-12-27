--!optimize 2
-- ============================================================================
-- TradingAlgorithm.luau  [v12.0.0 — Script 1 of 2]
-- Complete v12 Quant Engine:
--   • Speed Horizon Modes: MINUTES (0-5m, >=1% Net Insured), HALF_HOUR (6-30m),
--     HOURLY (30-60m+), ADAPTIVE (All Speeds), NONE (Scan & Analyze Only)
--   • Trade Insurance Engine (Depth, Velocity, Spread, Stability & Fee Guard)
--   • Movement-Only Timestamped Microstructure + Red/Green OHLC Bucket Blocks
--   • 30% Similarity Trajectory Clustering for Multi-Stock Exchange Charting
--   • Multi-Horizon Self-Calibrating Predictor (30s / 1m / 1h) + Pattern Log
--   • User Suggestion Evaluator (Buy / Sell / Focus / Target + Reason Log)
--   • Preserves Confidence Gate, Idle Probes, Regret Loops & Offline Drift
-- ============================================================================

local Algo = {}
Algo.VERSION = "12.1.0-TradingAlgorithm"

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

Algo.SPEED_ORDER = { "ADAPTIVE", "MINUTES", "HALF_HOUR", "HOURLY", "NONE" }
Algo.SPEED_CONFIG = {
	MINUTES = {
		label = "MINUTES (0-5m | 1%+)", minCycleSec = 0, maxCycleSec = 300,
		minRoiPct = 1.0, cushion = 0.008, bidTtlSec = 75, askMatchSec = 12,
		bidOutbidSec = 15, trailWaitSec = 35, insuranceReq = 64, allowProbes = true,
	},
	HALF_HOUR = {
		label = "HALF-HR (6-30m)", minCycleSec = 300, maxCycleSec = 1800,
		minRoiPct = 4.5, cushion = 0.030, bidTtlSec = 240, askMatchSec = 35,
		bidOutbidSec = 35, trailWaitSec = 90, insuranceReq = 54, allowProbes = true,
	},
	HOURLY = {
		label = "HOURLY (30-60m+)", minCycleSec = 1800, maxCycleSec = 7200,
		minRoiPct = 9.0, cushion = 0.050, bidTtlSec = 480, askMatchSec = 60,
		bidOutbidSec = 50, trailWaitSec = 120, insuranceReq = 48, allowProbes = true,
	},
	ADAPTIVE = {
		label = "ALL-SPEED ADAPTIVE", minCycleSec = 0, maxCycleSec = 7200,
		minRoiPct = 2.0, cushion = 0.025, bidTtlSec = 210, askMatchSec = 25,
		bidOutbidSec = 25, trailWaitSec = 60, insuranceReq = 56, allowProbes = true,
	},
	NONE = {
		label = "NONE (SCAN ONLY)", minCycleSec = 0, maxCycleSec = 7200,
		minRoiPct = 6.0, cushion = 0.040, bidTtlSec = 300, askMatchSec = 60,
		bidOutbidSec = 45, trailWaitSec = 120, insuranceReq = 60, allowProbes = false,
	},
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
		if PetsMod.LimitedStacks and PetsMod.LimitedStacks[info.Id] then rName = "MYTHIC"
		elseif type(DefsMod.RarityOf) == "function" then
			local ok, rObj = pcall(DefsMod.RarityOf, info.Id)
			if ok and type(rObj) == "table" and rObj.name then rName = string.upper(rObj.name) end
		end
	elseif info.Type == "gear" and EquipMod and MetaMod then
		local okD, def = pcall(EquipMod.Def, info.Id)
		if okD and type(def) == "table" and MetaMod.GearRarities and MetaMod.GearRarities[def.r] then rName = string.upper(MetaMod.GearRarities[def.r].name) end
	elseif info.Type == "pet" and PetsMod then
		local okD, def = pcall(PetsMod.Def, info.Id)
		if okD and type(def) == "table" and PetsMod.Rarities and PetsMod.Rarities[def.rarity] then rName = string.upper(PetsMod.Rarities[def.rarity].name) end
	elseif info.Type == "pskin" and PetsMod and PetsMod.Skins then
		local sk = PetsMod.Skins[info.Id]
		if sk and PetsMod.Rarities and PetsMod.Rarities[sk.r] then rName = string.upper(PetsMod.Rarities[sk.r].name) end
	elseif info.Type == "fskin" then rName = "VANITY"
	else
		local sk = info.StackKey
		if info.Type == "voucher" or sk == "beast" or sk == "winter_egg" or sk == "mtoken" then rName = "MYTHIC"
		elseif sk == "lootbag" or sk == "wbbag" or sk == "captoken" or sk == "ekey" or sk == "christmasCapsules" or sk == "aticket" then rName = "LEGENDARY"
		elseif sk == "scroll_l" or sk == "crest" or sk == "revive" then rName = "EPIC"
		elseif sk == "egg" or sk == "scroll_m" then rName = "RARE" end
	end
	if not rName or not Algo.RARITY_COLORS[rName] then
		local fc = info.FeeClass
		if fc == "divine" then rName = "DIVINE" elseif fc == "secret" then rName = "SECRET" elseif fc == "limited" then rName = "LIMITED"
		elseif fc == "mythic" then rName = "MYTHIC" else rName = "COMMON" end
	end
	return rName, Algo.RARITY_COLORS[rName] or Algo.RARITY_COLORS.COMMON
end

-- ============================================================================
-- 2. Hot Keys, Online Priors & In-App Manual Docs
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

Algo.MANUAL_DOCS = {
	MODES = {
		{ name = "MINUTES (0-5m)",  desc = "Rapid insured flips even at >=1% net profit; requires active buyer velocity, tight bid/ask & fast exits." },
		{ name = "HALF_HOUR (6-30m)",desc = "Balanced medium-cycle flips (4.5%+ net ROI) with steady turnover." },
		{ name = "HOURLY (30-60m+)",desc = "Patience mode targeting wider 9%+ spread margins and rare/graded flips." },
		{ name = "ADAPTIVE (ALL)",  desc = "Combines ALL speeds dynamically, weighting fastest Gems/Hr insured opportunities." },
		{ name = "NONE (SCAN)",     desc = "Continuous whole-market instant scan, charts & predictions ON, zero auto-trades." },
		{ name = "OVERDRIVE",       desc = "Fuses REACTIVE + STEADY + SNIPER + PROFIT + X-GRADE + Idle 0-Fee Price Probes." },
		{ name = "REACTIVE_FAST",   desc = "Turbo: buys cheap asks on busy stacks in bulk; 3s buy wait, 20s sell wait, 0.5% net minimum." },
		{ name = "STEADY_FAST",     desc = "Targets affordable (<=26% budget) steady movers for smooth compounding." },
		{ name = "SAFE",            desc = "Strict high-demand, high-Confidence (>=72) items with deep buyer protection." },
	},
	THOUGHTS = {
		{ tag = "INSTANT WIN",      desc = "Top Buyer Bid > Cheapest Ask after Fee+Tax -> zero-risk instant profit." },
		{ tag = "SUPPLY SQUEEZE",   desc = "Listings dropped >=35% while Ask climbed -> strong upward momentum." },
		{ tag = "BOTTOM REVERSAL",  desc = "Oversold dip (Z <= -1.2) hooking upward on RSI -> high-probability bounce." },
		{ tag = "CHEAP DEAL",       desc = "Live Ask sits >=15% below verified TWAP/Market fair price." },
		{ tag = "HOT & STEADY",     desc = "High demand & low swing volatility -> prime fast insured target." },
		{ tag = "ILLIQUID TRAP",    desc = "Fake/manipulated Market spike or 0-Bid 1-listing trap -> blocked automatically." },
		{ tag = "PRICE DROPPING",   desc = "Sellers actively undercutting downward -> bot waits for floor." },
		{ tag = "OVERSUPPLIED",     desc = "Too many listings vs sales velocity -> slow/dead slot trap." },
	},
	RULES = {
		"• INSTANT WHOLE-POOL SCAN & ANALYSIS: Batch 50-key delta probes trigger express orderbook scans on any price shift.",
		"• MOVEMENT-ONLY LIVE GRAPHS: Charts never advance with flat points; they plot strictly when real market or PnL movement occurs.",
		"• CHARTS TAB (1<->2<->3): View 1 clusters >=70% similar stocks (<=30% diff); View 2 scores 30s/1m/1h prediction accuracy; View 3 tracks Algo thoughts & your suggestions.",
		"• TRADE INSURANCE FOR 1% MINUTES FLIPS: Checks depth, recent buyer hits, non-dropping slope, fee ratio & live Rem.Guide price right before buying.",
		"• CLICK & SUGGEST: Click any line/block on View 1 for a 20s popup near your cursor to Suggest Buy/Sell/Focus/Target directly to the algorithm.",
	},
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
-- 3. Strategy Presets, Self-Modifier & Offline Drift Analyzer
-- ============================================================================
Algo.MODE_ORDER = { "OVERDRIVE", "AUTO", "REACTIVE_FAST", "STEADY_FAST", "PROFIT", "SAFE", "SCALPER", "SNIPER" }

Algo.BASE_PRESETS = {
	OVERDRIVE = {
		bidDisc = 0.82, sellMult = 0.98, snipeMaxRatio = 0.88, undercutCushion = 0.04,
		minRoiPct = 6, minConfidence = 54, tLiqMin = 24, maxStopLossPct = 6, bidTtlSec = 180,
		maxListed = 200000, reserveSlot = 0, requireMarket = false, allowDualSide = true,
		gammaRisk = 0.22, exactOnly = false, steadyOnly = false, overdrive = true, maxBudgetPct = 36,
	},
	SAFE = {
		bidDisc = 0.80, sellMult = 0.95, snipeMaxRatio = 0.82, undercutCushion = 0.08,
		minRoiPct = 14, minConfidence = 72, tLiqMin = 75, maxStopLossPct = 4, bidTtlSec = 660,
		maxListed = 350, reserveSlot = 1, requireMarket = true, allowDualSide = false,
		gammaRisk = 0.45, exactOnly = false, steadyOnly = false, overdrive = false, maxBudgetPct = 30,
	},
	REACTIVE_FAST = {
		bidDisc = 0.85, sellMult = 0.98, snipeMaxRatio = 0.88, undercutCushion = 0.03,
		minRoiPct = 5, minConfidence = 52, tLiqMin = 20, maxStopLossPct = 6, bidTtlSec = 150,
		maxListed = 200000, reserveSlot = 0, requireMarket = false, allowDualSide = true,
		gammaRisk = 0.18, exactOnly = true, steadyOnly = false, overdrive = false, maxBudgetPct = 40,
	},
	STEADY_FAST = {
		bidDisc = 0.82, sellMult = 0.96, snipeMaxRatio = 0.86, undercutCushion = 0.04,
		minRoiPct = 6, minConfidence = 58, tLiqMin = 26, maxStopLossPct = 5, bidTtlSec = 220,
		maxListed = 150000, reserveSlot = 0, requireMarket = false, allowDualSide = true,
		gammaRisk = 0.24, exactOnly = false, steadyOnly = true, overdrive = false, maxBudgetPct = 26,
	},
	PROFIT = {
		bidDisc = 0.77, sellMult = 1.02, snipeMaxRatio = 0.85, undercutCushion = 0.07,
		minRoiPct = 15, minConfidence = 62, tLiqMin = 60, maxStopLossPct = 6, bidTtlSec = 420,
		maxListed = 1800, reserveSlot = 1, requireMarket = false, allowDualSide = false,
		gammaRisk = 0.30, exactOnly = false, steadyOnly = false, overdrive = false, maxBudgetPct = 36,
	},
	SCALPER = {
		bidDisc = 0.86, sellMult = 0.95, snipeMaxRatio = 0.91, undercutCushion = 0.04,
		minRoiPct = 4, minConfidence = 52, tLiqMin = 16, maxStopLossPct = 7, bidTtlSec = 135,
		maxListed = 250000, reserveSlot = 0, requireMarket = false, allowDualSide = true,
		gammaRisk = 0.16, exactOnly = false, steadyOnly = false, overdrive = false, maxBudgetPct = 42,
	},
	SNIPER = {
		bidDisc = 0.74, sellMult = 0.98, snipeMaxRatio = 0.81, undercutCushion = 0.08,
		minRoiPct = 12, minConfidence = 62, tLiqMin = 30, maxStopLossPct = 6, bidTtlSec = 240,
		maxListed = 12000, reserveSlot = 1, requireMarket = false, allowDualSide = false,
		gammaRisk = 0.28, exactOnly = true, steadyOnly = false, overdrive = false, maxBudgetPct = 38,
	},
}

function Algo.GetEffectivePreset(modeName: string, learningDb: any?): any
	local base = Algo.BASE_PRESETS[modeName] or Algo.BASE_PRESETS.OVERDRIVE
	local out = table.clone(base)
	local deltas = learningDb and learningDb.presetDeltas and learningDb.presetDeltas[modeName] or nil
	if type(deltas) == "table" then
		out.bidDisc = math.clamp(out.bidDisc + (tonumber(deltas.bidDisc) or 0), 0.68, 0.90)
		out.sellMult = math.clamp(out.sellMult + (tonumber(deltas.sellMult) or 0), 0.90, 1.08)
		out.undercutCushion = math.clamp(out.undercutCushion + (tonumber(deltas.undercutCushion) or 0), 0.02, 0.13)
		out.minRoiPct = math.clamp(out.minRoiPct + (tonumber(deltas.minRoiPct) or 0), 1, 30)
		out.tLiqMin = math.clamp(out.tLiqMin + (tonumber(deltas.tLiqMin) or 0), 8, 120)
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
	if not hs then hs = { trades = 0, wins = 0, net = 0, emaHoldSec = holdSec }; learningDb.hourStats[hr] = hs end
	hs.trades += 1; if net >= 0 then hs.wins += 1 end; hs.net += net; hs.emaHoldSec = hs.emaHoldSec * 0.75 + holdSec * 0.25
end

function Algo.GetHourlyLiquidityFactor(learningDb: any, tsSec: number?): number
	if type(learningDb) ~= "table" or type(learningDb.hourStats) ~= "table" then return 1.0 end
	local hs = learningDb.hourStats[tostring(os.date("!*t", tsSec or os.time()).hour)]
	if not hs or (hs.trades or 0) < 3 then return 1.0 end
	local wr = hs.wins / math.max(1, hs.trades)
	return (wr >= 0.80 and hs.net > 0) and 1.12 or (wr < 0.50 and 0.85 or 1.0)
end

function Algo.ComputeCategoryMomentum(learningDb: any, parseKeyFn: (string) -> any): { [string]: number }
	local weights, byCat = {}, {}
	local ledger = (learningDb and type(learningDb.ledger) == "table") and learningDb.ledger or {}
	for i = math.max(1, #ledger - 39), #ledger do
		local tr = ledger[i]; local info = tr and parseKeyFn(tr.key)
		if info and (tr.buy or 0) > 0 then
			local cat = Algo.ResolveCategory(info)
			if not byCat[cat] then byCat[cat] = { w = 0, n = 0, net = 0 } end
			byCat[cat].n += 1; byCat[cat].net += (tr.net or 0); if (tr.net or 0) >= 0 then byCat[cat].w += 1 end
		end
	end
	for cat, d in pairs(byCat) do
		if d.n >= 3 then
			local wr = d.w / d.n
			weights[cat] = (wr >= 0.75 and d.net > 0) and 1.20 or ((wr < 0.45 or d.net < 0) and 0.82 or 1.0)
		end
	end
	return weights
end

function Algo.ApplySellRegret(perf: any, holdSec: number, predSellSec: number?, wasInstantBid: boolean)
	if not perf then return end
	if not wasInstantBid and holdSec <= 20 then
		perf.sellBias = math.clamp((perf.sellBias or 0) + 0.015, -0.05, 0.06)
	elseif (predSellSec or 0) > 60 and holdSec > predSellSec * 2.5 then
		perf.sellBias = math.clamp((perf.sellBias or 0) - 0.015, -0.05, 0.06)
	end
end

function Algo.ComputeOfflineDrift(prevSnap: { [string]: any }, currStats: { [string]: any }): { string }
	local movers = {}
	for tag, prev in pairs(prevSnap or {}) do
		local cur = currStats[tag]
		if cur and (prev.mkt or 0) > 0 and (cur.market or 0) > 0 then
			local pct = ((cur.market - prev.mkt) / prev.mkt) * 100
			if math.abs(pct) >= 10 then
				movers[#movers + 1] = { key = cur.key, pct = pct, lDelta = (cur.listed or 0) - (prev.listed or 0) }
			end
		end
	end
	table.sort(movers, function(a, b) return math.abs(a.pct) > math.abs(b.pct) end)
	local out = {}
	for i = 1, math.min(5, #movers) do
		local m = movers[i]
		out[#out + 1] = string.format("Offline Drift: %s Market %+.1f%% (Listed %+d)", m.key, m.pct, m.lDelta)
	end
	return out
end

function Algo.PushPatternInsight(learningDb: any, category: string, summary: string, reason: string, colTag: string?)
	if type(learningDb) ~= "table" then return end
	if type(learningDb.patternInsights) ~= "table" then learningDb.patternInsights = {} end
	table.insert(learningDb.patternInsights, 1, {
		ts = os.time(), cat = category, text = summary, reason = reason, tag = colTag or "LEARN",
	})
	while #learningDb.patternInsights > 60 do table.remove(learningDb.patternInsights) end
end

function Algo.SelfModifyPresets(learningDb: any): { string }
	local changes = {}; if type(learningDb) ~= "table" then return changes end
	local ledger = type(learningDb.ledger) == "table" and learningDb.ledger or {}; if #ledger < 6 then return changes end
	if type(learningDb.presetDeltas) ~= "table" then learningDb.presetDeltas = {} end
	if type(learningDb.presetAuditLog) ~= "table" then learningDb.presetAuditLog = {} end

	local sumRatio, nRatio, byMode = 0, 0, {}
	for i = math.max(1, #ledger - 11), #ledger do
		local tr = ledger[i]; local m = tr.mode or "OVERDRIVE"
		if not byMode[m] then byMode[m] = { w = 0, l = 0, reprice = 0 } end
		if (tr.net or 0) >= 0 then byMode[m].w += 1 else byMode[m].l += 1 end
		if tr.repriced then byMode[m].reprice += 1 end
		if (tr.predSellSec or 0) > 30 and (tr.holdSec or 0) > 10 then
			sumRatio += math.clamp(tr.holdSec / tr.predSellSec, 0.35, 3.0); nRatio += 1
		end
	end

	if nRatio >= 4 then
		local prevScale = tonumber(learningDb.timeCalibration) or 1.0
		local nextScale = math.clamp(prevScale * 0.70 + (sumRatio / nRatio) * 0.30, 0.50, 2.20)
		if math.abs(nextScale - prevScale) >= 0.03 then
			learningDb.timeCalibration = math.floor(nextScale * 100 + 0.5) / 100
			local msg = string.format("Time model %.2fx -> %.2fx", prevScale, learningDb.timeCalibration)
			changes[#changes + 1] = msg
			Algo.PushPatternInsight(learningDb, "TIME_CAL", msg, "Hold durations shifted vs estimated sell times", "INFO")
		end
	end

	for mName, ms in pairs(byMode) do
		local tot = ms.w + ms.l
		if tot >= 4 and Algo.BASE_PRESETS[mName] then
			if not learningDb.presetDeltas[mName] then learningDb.presetDeltas[mName] = {} end
			local d, wr, rep = learningDb.presetDeltas[mName], ms.w / tot, ms.reprice / tot
			if wr < 0.62 then
				d.undercutCushion = math.clamp((d.undercutCushion or 0) + 0.01, -0.02, 0.05)
				d.bidDisc = math.clamp((d.bidDisc or 0) - 0.015, -0.08, 0.05)
				d.minRoiPct = math.clamp((d.minRoiPct or 0) + 2, -3, 8)
				d.gammaRisk = math.clamp((d.gammaRisk or 0) + 0.05, -0.10, 0.25)
				local msg = string.format("%s WR %.0f%% -> raised cushion", mName, wr * 100)
				changes[#changes + 1] = msg
				Algo.PushPatternInsight(learningDb, "PRESET_TUNE", msg, "Win rate fell <62%; tightened safety margin", "WARN")
			elseif wr >= 0.85 and rep <= 0.15 then
				d.bidDisc = math.clamp((d.bidDisc or 0) + 0.01, -0.08, 0.05)
				d.gammaRisk = math.clamp((d.gammaRisk or 0) - 0.03, -0.10, 0.25)
				local msg = string.format("%s WR %.0f%% -> nudged Bid +1%%", mName, wr * 100)
				changes[#changes + 1] = msg
				Algo.PushPatternInsight(learningDb, "PRESET_TUNE", msg, "Win rate >=85% with low reprices", "GOOD")
			end
			if rep > 0.30 then
				d.sellMult = math.clamp((d.sellMult or 0) - 0.015, -0.06, 0.03)
				local msg = string.format("%s reprice %.0f%% -> Sell -1.5%%", mName, rep * 100)
				changes[#changes + 1] = msg
				Algo.PushPatternInsight(learningDb, "PRESET_TUNE", msg, "Too many reprices (>30%); faster exit pricing", "INFO")
			end
		end
	end

	for _, c in ipairs(changes) do table.insert(learningDb.presetAuditLog, 1, { ts = os.time(), text = c }) end
	while #learningDb.presetAuditLog > 40 do table.remove(learningDb.presetAuditLog) end
	return changes
end

-- ============================================================================
-- 4. Movement-Only Microstructure Ingestion & OHLC Block Builder
-- ============================================================================
function Algo.IngestTimestampedSample(st: any, info: any, g: number, l: number, data: any, nowSec: number, rarity: string, category: string): ({ any }, boolean)
	local inferredTrades = {}
	if type(st.samplesList) ~= "table" then st.samplesList = {} end
	if type(st.hourlyBars) ~= "table" then st.hourlyBars = {} end
	if type(st.askHist) ~= "table" then st.askHist = {} end
	if type(st.mktHist) ~= "table" then st.mktHist = {} end
	if type(st.listedHist) ~= "table" then st.listedHist = {} end
	if type(st.movementEvents) ~= "table" then st.movementEvents = {} end

	local ask = tonumber(data.Ask) or 0
	local bid = tonumber(data.Bid) or 0
	local mkt = tonumber(data.Market) or 0
	local rec = tonumber(data.Recent) or 0
	local gui = tonumber(data.Guide) or 0
	local listed = tonumber(data.Listed) or 0
	local forSale = tonumber(data.ForSale) or 0

	local prevListed, prevAsk, prevBid, prevRec, prevMkt = st.listed or 0, st.ask or 0, st.bid or 0, st.recent or 0, st.market or 0
	local dtHr = (st.updatedAt and st.updatedAt > 0) and math.max((nowSec - st.updatedAt) / 3600, 1 / 3600) or 0.02

	local priceChanged = (st.samples or 0) == 0 or (ask ~= prevAsk) or (bid ~= prevBid) or (mkt ~= prevMkt) or (rec ~= prevRec) or (listed ~= prevListed)

	if (st.samples or 0) > 0 then
		local unitsBought = 0
		if prevListed > listed and ask >= prevAsk then
			unitsBought = prevListed - listed
			local px = (rec > 0 and rec) or (prevAsk > 0 and prevAsk) or (mkt > 0 and mkt) or ask
			if px > 0 then
				inferredTrades[#inferredTrades + 1] = {
					ts = nowSec, key = info.Key, name = info.Name, rarity = rarity, category = category, g = g, l = l,
					units = unitsBought, price = px, gems = unitsBought * px,
					side = (prevAsk > 0 and ask >= prevAsk * 1.04 and unitsBought >= 2) and "PRICE_BREAKOUT" or "BUYER_HIT_ASK",
				}
			end
		elseif rec > 0 and prevRec > 0 and rec ~= prevRec then
			unitsBought = 1
			inferredTrades[#inferredTrades + 1] = {
				ts = nowSec, key = info.Key, name = info.Name, rarity = rarity, category = category, g = g, l = l,
				units = 1, price = rec, gems = rec, side = (prevBid > 0 and rec <= prevBid) and "SELLER_TO_BID" or "TRADE_PRINT",
			}
		elseif prevBid > 0 and (bid == 0 or bid < prevBid) and ask >= prevAsk then
			inferredTrades[#inferredTrades + 1] = {
				ts = nowSec, key = info.Key, name = info.Name, rarity = rarity, category = category, g = g, l = l,
				units = 1, price = prevBid, gems = prevBid, side = "SELLER_TO_BID",
			}
		elseif (listed - prevListed) >= 3 and ask > 0 and prevAsk > 0 and ask <= prevAsk * 0.96 then
			inferredTrades[#inferredTrades + 1] = {
				ts = nowSec, key = info.Key, name = info.Name, rarity = rarity, category = category, g = g, l = l,
				units = listed - prevListed, price = ask, gems = (listed - prevListed) * ask, side = "SUPPLY_SURGE",
			}
		end

		local moved = (#inferredTrades > 0 and 1.3 or 0) + ((ask > 0 and prevAsk > 0 and ask ~= prevAsk) and 0.9 or 0) + ((bid ~= prevBid) and 0.6 or 0) + ((listed ~= prevListed) and 0.6 or 0)
		st.churnPerHr = (st.churnPerHr or 0) * 0.70 + math.min(240, moved / dtHr) * 0.30
		st.unitsBoughtPerHr = (st.unitsBoughtPerHr or 0) * 0.72 + math.min(3000, unitsBought / dtHr) * 0.28

		local bH, sD = 0, 0
		for _, tr in ipairs(inferredTrades) do
			if tr.side == "BUYER_HIT_ASK" or tr.side == "PRICE_BREAKOUT" then bH += 1 elseif tr.side == "SELLER_TO_BID" or tr.side == "SUPPLY_SURGE" then sD += 1 end
		end
		if bH + sD > 0 then st.buyPressurePct = (st.buyPressurePct or 50) * 0.75 + (bH / (bH + sD) * 100) * 0.25 end
	end

	-- Movement-Only history appends (no flat duplicate pushing!)
	local refPx = (ask > 0 and ask) or (mkt > 0 and mkt) or (rec > 0 and rec) or gui
	if priceChanged then
		st.lastDeltaTs = nowSec
		st.samplesList[#st.samplesList + 1] = { t = nowSec, ask = ask, bid = bid, mkt = mkt, rec = rec, gui = gui, listed = listed, fs = forSale }
		while #st.samplesList > 40 do table.remove(st.samplesList, 1) end

		if refPx > 0 then
			local prevEv = st.movementEvents[#st.movementEvents]
			local evPx = (ask > 0 and ask) or refPx
			local lastEvPx = prevEv and prevEv.c or evPx
			st.movementEvents[#st.movementEvents + 1] = {
				t = nowSec, o = lastEvPx, h = math.max(lastEvPx, evPx), l = math.min(lastEvPx, evPx), c = evPx,
				bid = bid, mkt = mkt, listed = listed, dir = (evPx >= lastEvPx) and 1 or -1,
			}
			while #st.movementEvents > 150 do table.remove(st.movementEvents, 1) end
		end

		if mkt > 0 and (#st.mktHist == 0 or st.mktHist[#st.mktHist] ~= mkt) then
			st.mktHist[#st.mktHist + 1] = mkt; while #st.mktHist > 28 do table.remove(st.mktHist, 1) end
			if (st.emaMarket or 0) > 0 then
				st.volPct = (st.volPct or 0) * 0.75 + (math.abs(mkt - st.emaMarket) / st.emaMarket * 100) * 0.25
				st.emaMarket = st.emaMarket * 0.70 + mkt * 0.30
			else st.emaMarket = mkt end
		end
		if ask > 0 and (#st.askHist == 0 or st.askHist[#st.askHist] ~= ask) then
			st.askHist[#st.askHist + 1] = ask; while #st.askHist > 28 do table.remove(st.askHist, 1) end
			st.emaAsk = ((st.emaAsk or 0) > 0) and (st.emaAsk * 0.70 + ask * 0.30) or ask
		end
		if #st.listedHist == 0 or st.listedHist[#st.listedHist] ~= listed then
			st.listedHist[#st.listedHist + 1] = listed; while #st.listedHist > 28 do table.remove(st.listedHist, 1) end
		end
	end

	local barBucket = math.floor(nowSec / 1800) * 1800
	local lastBar = st.hourlyBars[#st.hourlyBars]
	if refPx > 0 then
		if not lastBar or lastBar.t ~= barBucket then
			st.hourlyBars[#st.hourlyBars + 1] = { t = barBucket, avg = refPx, loAsk = (ask > 0 and ask or refPx), hiBid = (bid > 0 and bid or 0), n = 1 }
			while #st.hourlyBars > 24 do table.remove(st.hourlyBars, 1) end
		elseif priceChanged then
			lastBar.n += 1; lastBar.avg = math.floor(lastBar.avg + (refPx - lastBar.avg) / lastBar.n)
			if ask > 0 and ask < lastBar.loAsk then lastBar.loAsk = ask end
			if bid > lastBar.hiBid then lastBar.hiBid = bid end
		end
	end

	st.ask = ask; st.bid = bid; st.listed = listed; st.forSale = forSale
	st.market = mkt; st.recent = rec; st.guide = gui; st.rarity = rarity; st.category = category
	st.samples = (st.samples or 0) + 1
	if not st.firstSeenAt or st.firstSeenAt == 0 then st.firstSeenAt = nowSec end
	st.updatedAt = nowSec

	local uHr, churn = st.unitsBoughtPerHr or 0, st.churnPerHr or 0
	local bidTight = (bid > 0 and ask > 0) and math.clamp(bid / ask, 0, 1) or 0
	local dScore = math.clamp(math.min(35, churn * 1.6) + math.min(30, uHr * 0.8) + (bid > 0 and (12 + bidTight * 13) or 0) + (mkt > 0 and rec > 0 and 10 or 0) + (Algo.IsHot(info.Key, info) and 12 or 0), 0, 100)
	st.demandScore = math.floor(dScore + 0.5); st.gemVolPerHr = math.floor(uHr * math.max(1, refPx))
	st.hoursSupply = (listed > 0) and (listed / math.max(0.15, uHr + churn * 0.25)) or 0
	if dScore >= 75 then st.demandLabel = "EXTREME"; st.demandCol = Color3.fromRGB(56, 232, 145)
	elseif dScore >= 52 then st.demandLabel = "HIGH"; st.demandCol = Color3.fromRGB(95, 215, 140)
	elseif dScore >= 30 then st.demandLabel = "MODERATE"; st.demandCol = Color3.fromRGB(246, 198, 72)
	elseif dScore >= 14 then st.demandLabel = "LOW"; st.demandCol = Color3.fromRGB(255, 148, 68)
	else st.demandLabel = "DEAD"; st.demandCol = Color3.fromRGB(240, 82, 92) end

	return inferredTrades, priceChanged
end

function Algo.BuildMarketActivitySummary(allRows: { any }, globalTape: { any }, nowSec: number?): any
	local tNow, recentTrades5m, gemVol5m = nowSec or os.time(), 0, 0
	for _, tr in ipairs(globalTape or {}) do if (tNow - (tr.ts or 0)) <= 300 then recentTrades5m += 1; gemVol5m += (tonumber(tr.gems) or 0) end end
	local topVol, topPump, topDump, maxVol, maxSlope, minSlope = nil, nil, nil, -1, 0.05, -0.05
	for _, r in ipairs(allRows or {}) do
		if (r.gemVolPerHr or 0) > maxVol then maxVol = r.gemVolPerHr; topVol = r end
		local sl = (r.ind and r.ind.slopePctMin) or 0
		if sl > maxSlope and (r.demandScore or 0) >= 25 then maxSlope = sl; topPump = r end
		if sl < minSlope and (r.listed or 0) >= 3 then minSlope = sl; topDump = r end
	end
	return { tradesPerMin = math.floor((recentTrades5m / 5) * 10 + 0.5) / 10, gemVolPerHr = math.floor(gemVol5m * 12), topVol = topVol, topPump = topPump, topDump = topDump }
end

-- ============================================================================
-- 5. Technical Indicators, Confidence, Trade Insurance & Predictions
-- ============================================================================
local function calcEMA(arr: { number }, period: number): number
	if #arr == 0 then return 0 end; local k, e = 2 / (period + 1), arr[1]; for i = 2, #arr do e = arr[i] * k + e * (1 - k) end; return e
end

local function calcRSIAndPrev(arr: { number }, period: number): (number, number)
	if #arr < 3 then return 50, 50 end
	local function rAt(endIdx: number): number
		if endIdx < 3 then return 50 end; local g, l = 0, 0
		for i = math.max(2, endIdx - period + 1), endIdx do local d = arr[i] - arr[i - 1]; if d > 0 then g += d else l -= d end end
		return (g + l == 0) and 50 or (l == 0 and 100 or (100 - 100 / (1 + g / l)))
	end
	return rAt(#arr), rAt(#arr - 1)
end

local function calcKaufmanER(arr: { number }, win: number): number
	if #arr < 3 then return 0.35 end; local sIdx = math.max(1, #arr - win + 1)
	local netMove, pathSum = math.abs(arr[#arr] - arr[sIdx]), 0
	for i = sIdx + 1, #arr do pathSum += math.abs(arr[i] - arr[i - 1]) end
	return (pathSum > 0) and math.clamp(netMove / pathSum, 0, 1) or 0.35
end

local function computeTimestampedDynamics(st: any, fairRef: number): (number, number, number)
	local sl = type(st.samplesList) == "table" and st.samplesList or {}; local n = #sl
	if n < 2 then return fairRef, 0, 0 end
	local nowT, wSum, wValSum, pts = sl[n].t or os.time(), 0, 0, {}
	for i = 1, n do
		local s = sl[i]; local px = ((tonumber(s.rec) or 0) > 0 and tonumber(s.rec)) or ((tonumber(s.mkt) or 0) > 0 and tonumber(s.mkt)) or (tonumber(s.ask) or 0)
		if px > 0 then
			local w = math.exp(-0.693 * (math.max(0, nowT - (s.t or nowT)) / 900)) * ((i > 1 and (sl[i - 1].listed or 0) > (s.listed or 0)) and (1 + math.min(3, ((sl[i - 1].listed or 0) - (s.listed or 0)) * 0.25)) or 1)
			wSum += w; wValSum += (px * w); pts[#pts + 1] = { t = (s.t or nowT) - (sl[1].t or nowT), p = px }
		end
	end
	local twapFair, m = (wSum > 0) and math.floor(wValSum / wSum) or fairRef, #pts
	if m < 3 then return twapFair, 0, 0 end
	local tMean, pMean = 0, 0; for _, pt in ipairs(pts) do tMean += pt.t; pMean += pt.p end; tMean /= m; pMean /= m
	local num, den = 0, 0; for _, pt in ipairs(pts) do num += (pt.t - tMean) * (pt.p - pMean); den += (pt.t - tMean) ^ 2 end
	local slope = (den > 0 and pMean > 0) and ((num / den) * 60 / pMean * 100) or 0
	local mid = math.floor(m / 2)
	local s1 = (pts[mid].t > pts[1].t and pts[1].p > 0) and ((pts[mid].p - pts[1].p) / pts[1].p * 100 / math.max(0.1, (pts[mid].t - pts[1].t) / 60)) or 0
	local s2 = (pts[m].t > pts[mid].t and pts[mid].p > 0) and ((pts[m].p - pts[mid].p) / pts[mid].p * 100 / math.max(0.1, (pts[m].t - pts[mid].t) / 60)) or 0
	return twapFair, slope, s2 - s1
end

function Algo.ComputeIndicators(st: any, fairRef: number): any
	fairRef = math.max(1, tonumber(fairRef) or 1)
	local ah = type(st.askHist) == "table" and st.askHist or {}
	local mh = type(st.mktHist) == "table" and st.mktHist or {}
	local lh = type(st.listedHist) == "table" and st.listedHist or {}
	local ask, bid, listed = st.ask or 0, st.bid or 0, st.listed or 0
	local priceSeries = (#ah >= 2) and ah or mh
	local ema3, ema8, ema10 = calcEMA(priceSeries, 3), calcEMA(priceSeries, 8), calcEMA(priceSeries, 10)
	local trend = (ema10 > 0) and ((ema3 > ema10 * 1.015 and "UP") or (ema3 < ema10 * 0.975 and "DOWN") or "FLAT") or "FLAT"
	local twapFair, slopePctMin, accelPctMin = computeTimestampedDynamics(st, fairRef)

	local todayLo, todayHi = (ask > 0 and ask or fairRef), fairRef
	if type(st.hourlyBars) == "table" then
		for _, hb in ipairs(st.hourlyBars) do
			if (hb.loAsk or 0) > 0 and hb.loAsk < todayLo then todayLo = hb.loAsk end
			if (hb.avg or 0) > todayHi then todayHi = hb.avg end
		end
	end

	local mean, sumSq, n = 0, 0, #priceSeries
	if n > 0 then for _, v in ipairs(priceSeries) do mean += v end; mean /= n; for _, v in ipairs(priceSeries) do sumSq += (v - mean) ^ 2 end else mean = fairRef end
	local stdDev = math.max((n >= 2) and math.sqrt(sumSq / n) or (fairRef * 0.05), math.max(1, fairRef * 0.02))
	local bbUp, bbLo = mean + 1.8 * stdDev, math.max(1, mean - 1.8 * stdDev)
	local refNow = (ask > 0) and ask or fairRef
	local pctB, zScore = (bbUp > bbLo) and math.clamp((refNow - bbLo) / (bbUp - bbLo), -0.2, 1.2) or 0.5, (refNow - mean) / stdDev
	local rsi, prevRsi = calcRSIAndPrev(priceSeries, 8)
	local rsiHookUp = (prevRsi <= 34 and rsi > prevRsi)

	local atrSum, atrCnt = 0, 0
	for i = 2, n do if priceSeries[i - 1] > 0 then atrSum += math.abs(priceSeries[i] - priceSeries[i - 1]) / priceSeries[i - 1]; atrCnt += 1 end end
	local atrPct = (atrCnt > 0) and (atrSum / atrCnt * 100) or (st.volPct or 4)
	local supplyRising = (#lh >= 2 and lh[#lh] > lh[#lh - 1])
	local isDropping = ((#ah >= 3 and ah[#ah] < ah[#ah - 1] * 0.985 and ah[#ah - 1] <= ah[#ah - 2]) or (#ah >= 3 and ah[#ah] < ah[#ah - 2] * 0.90 and supplyRising)) and not rsiHookUp
	local bottomReversal = (zScore <= -1.2 or pctB <= 0.16) and (rsiHookUp or accelPctMin > 0.25)
	local squeeze = (#lh >= 3 and lh[1] >= 4 and listed <= lh[1] * 0.65 and #ah >= 2 and ah[#ah] >= ah[#ah - 1] * 1.06)

	return {
		ema3 = ema3, ema8 = ema8, ema10 = ema10, macdLine = ema3 - ema8, trend = trend,
		twapFair = twapFair, todayLo = todayLo, todayHi = todayHi, slopePctMin = slopePctMin, accelPctMin = accelPctMin,
		stdDev = stdDev, bbUp = bbUp, bbLo = bbLo, pctB = pctB, zScore = zScore,
		rsi = rsi, prevRsi = prevRsi, rsiHookUp = rsiHookUp, bottomReversal = bottomReversal,
		er = calcKaufmanER(priceSeries, 8), atrPct = atrPct, isDropping = isDropping, supplyRising = supplyRising, squeeze = squeeze,
		weightedMid = (ask > 0 and bid > 0) and math.floor(bid + (ask - bid) * (listed > 25 and 0.38 or 0.55)) or twapFair,
	}
end

function Algo.ComputeEntryConfidence(st: any, info: any, ind: any, perf: any, fairRef: number): number
	local samples = tonumber(st.samples) or 0
	local sl = type(st.samplesList) == "table" and st.samplesList or {}
	local spanSec = (#sl >= 2) and math.max(0, (sl[#sl].t or 0) - (sl[1].t or 0)) or 0
	local depthPts = math.min(18, samples * 5) + math.min(12, math.floor(spanSec / 8))

	local quotes = {}
	if (st.market or 0) > 0 then quotes[#quotes + 1] = st.market end
	if (st.recent or 0) > 0 then quotes[#quotes + 1] = st.recent end
	if (ind.twapFair or 0) > 0 then quotes[#quotes + 1] = ind.twapFair end
	if (st.ask or 0) > 0 then quotes[#quotes + 1] = st.ask end
	local consPts = 10
	if #quotes >= 2 then
		local qMin, qMax = quotes[1], quotes[1]
		for _, q in ipairs(quotes) do if q < qMin then qMin = q end; if q > qMax then qMax = q end end
		local disp = (qMax > 0) and ((qMax - qMin) / qMax) or 1
		consPts = (disp <= 0.12 and 28) or (disp <= 0.25 and 22) or (disp <= 0.38 and 14) or 4
	end

	local stabPts = 22
	if ind.isDropping then stabPts -= 14 end
	if (ind.atrPct or 0) > 15 then stabPts -= 8 end
	if (st.listed or 0) <= 1 and (st.bid or 0) == 0 then stabPts -= 12 end
	stabPts = math.max(0, stabPts)

	local empPts = math.min(10, (st.demandScore or 0) * 0.12) + math.min(10, ((perf and perf.sellFills or 0) + (perf and perf.bidFills or 0)) * 3)
	if Algo.IsHot(st.key, info) then empPts = math.min(20, empPts + 5) end
	return math.clamp(math.floor(depthPts + consPts + stabPts + empPts + 0.5), 0, 100)
end

-- Trade Insurance Score (0..100) — guarantees rapid/1% flips have exit safety
function Algo.ComputeTradeInsurance(st: any, ind: any, buyPrice: number, sellPrice: number, net: number, fee: number, confidence: number, speedCfg: any): any
	local ask, bid, listed = st.ask or 0, st.bid or 0, st.listed or 0
	local churn, uHr = st.churnPerHr or 0, st.unitsBoughtPerHr or 0
	local bp = st.buyPressurePct or 50

	local score = 0
	local reasons = {}

	-- 1. Exit Buyer Support (Bid/Ask depth)
	if bid > 0 and buyPrice > 0 then
		local ratio = bid / buyPrice
		if ratio >= 1.12 then score += 32; reasons[#reasons + 1] = "Bid covers exit"
		elseif ratio >= 0.96 then score += 24; reasons[#reasons + 1] = "Tight Bid floor"
		elseif ratio >= 0.85 then score += 14 end
	elseif listed >= 3 and churn >= 10 then
		score += 12
	end

	-- 2. Live Trade Velocity (Speed)
	if churn >= 20 or uHr >= 12 then score += 26; reasons[#reasons + 1] = "Fast turnover"
	elseif churn >= 10 or uHr >= 5 then score += 18
	elseif churn >= 4 then score += 10 end

	-- 3. Orderbook Stability & Non-Dropping
	if not ind.isDropping and not ind.supplyRising then score += 20
	elseif not ind.isDropping then score += 10 end
	if bp >= 55 then score += 8 end

	-- 4. Confidence & Fee Safety
	if confidence >= 65 then score += 10 elseif confidence >= 52 then score += 5 end
	local feeSafe = (fee <= 0) or ((net / fee) >= 1.25)
	if not feeSafe then score -= 22; reasons[#reasons + 1] = "Thin vs Fee" end
	if ind.isDropping then score -= 25; reasons[#reasons + 1] = "Price dropping" end

	score = math.clamp(math.floor(score + 0.5), 0, 100)
	local req = (speedCfg and speedCfg.insuranceReq) or 56
	local insured = (score >= req) and feeSafe and not ind.isDropping
	local why = (#reasons > 0) and table.concat(reasons, ", ") or (insured and "Insured" or "Low liquidity/depth")
	return { score = score, insured = insured, reason = why }
end

-- Multi-Horizon Self-Calibrating Prediction Engine (30s / 1m / 1h)
Algo.PRED_HORIZONS = { ["30s"] = 30, ["1m"] = 60, ["1h"] = 3600 }

function Algo.ComputeMarketPrediction(st: any, ind: any, learningDb: any, horizonKey: string): any
	local hKey = Algo.PRED_HORIZONS[horizonKey] and horizonKey or "1m"
	local horizonSec = Algo.PRED_HORIZONS[hKey]
	local horizonMin = horizonSec / 60

	local psAll = learningDb and learningDb.predStats
	local hStat = (type(psAll) == "table" and psAll[hKey]) or nil
	local biasPct = hStat and (tonumber(hStat.biasPct) or 0) or 0
	local scale = hStat and (tonumber(hStat.scaleFactor) or 1.0) or 1.0

	-- Dampen slope over longer horizons (mean-reversion factor)
	local effMin = (hKey == "30s" and 0.5) or (hKey == "1m" and 1.0) or 18.0
	local slopeTerm = math.clamp((ind.slopePctMin or 0) * effMin * (0.4 + 0.6 * (ind.er or 0.35)), -12, 12)
	local accelTerm = math.clamp((ind.accelPctMin or 0) * (hKey == "30s" and 0.25 or 0.5), -4, 4)

	local mrTerm = 0
	if (ind.zScore or 0) <= -1.2 and (ind.rsiHookUp or (ind.rsi or 50) <= 32) then
		mrTerm = math.clamp(math.abs(ind.zScore) * 1.8, 0.8, 7.5)
	elseif (ind.zScore or 0) >= 1.5 and (ind.rsi or 50) >= 72 then
		mrTerm = -math.clamp(ind.zScore * 1.6, 0.8, 7.5)
	end
	if ind.squeeze then mrTerm += 3.2 end
	if ind.supplyRising and (st.buyPressurePct or 50) < 42 then mrTerm -= 2.0 end

	local rawPredPct = (slopeTerm + accelTerm + mrTerm) * scale + biasPct
	local predPct = math.clamp(rawPredPct, -22, 25)
	local refPx = (st.ask and st.ask > 0 and st.ask) or (st.market and st.market > 0 and st.market) or 1
	local predPrice = math.max(1, math.floor(refPx * (1 + predPct / 100)))

	local pat = ind.squeeze and "SQUEEZE_UP"
		or (ind.bottomReversal and "MEAN_REV_UP")
		or (predPct >= 1.8 and "MOMENTUM_UP")
		or (predPct <= -1.8 and "SUPPLY_DUMP")
		or "RANGE_FLAT"

	local dirHitRate = (hStat and (hStat.n or 0) >= 3) and (hStat.dirHits / hStat.n * 100) or 60
	return {
		horizon = hKey, horizonSec = horizonSec, predPct = predPct, predPrice = predPrice,
		pattern = pat, dirHitRate = dirHitRate, scale = scale, biasPct = biasPct,
		refPrice = refPx, horizonMin = horizonMin,
	}
end

function Algo.EvaluateDuePredictions(marketStats: { [string]: any }, learningDb: any, nowSec: number): number
	if type(learningDb) ~= "table" then return 0 end
	if type(learningDb.pendingPreds) ~= "table" then learningDb.pendingPreds = {} end
	if type(learningDb.predStats) ~= "table" then learningDb.predStats = {} end
	if type(learningDb.predHistory) ~= "table" then learningDb.predHistory = {} end

	local evaluated = 0
	for i = #learningDb.pendingPreds, 1, -1 do
		local pp = learningDb.pendingPreds[i]
		if nowSec >= (pp.dueAt or 0) then
			table.remove(learningDb.pendingPreds, i)
			local st = marketStats and marketStats[pp.tag]
			local curPx = st and ((tonumber(st.ask) or 0) > 0 and tonumber(st.ask) or tonumber(st.market) or 0) or 0
			if curPx > 0 and (pp.basePx or 0) > 0 then
				local actualPct = math.clamp(((curPx - pp.basePx) / pp.basePx) * 100, -40, 40)
				local hKey = pp.horizon or "1m"
				local hs = learningDb.predStats[hKey]
				if not hs then
					hs = { n = 0, dirHits = 0, emaAbsErr = 2.5, biasPct = 0, scaleFactor = 1.0 }
					learningDb.predStats[hKey] = hs
				end
				local err = actualPct - (pp.predPct or 0)
				local dirHit = ((actualPct >= 0 and (pp.predPct or 0) >= 0) or (actualPct < 0 and (pp.predPct or 0) < 0) or (math.abs(actualPct) < 0.4 and math.abs(pp.predPct or 0) < 0.8))
				hs.n += 1
				if dirHit then hs.dirHits += 1 end
				hs.emaAbsErr = hs.emaAbsErr * 0.82 + math.abs(err) * 0.18
				hs.biasPct = math.clamp(hs.biasPct * 0.85 + err * 0.15, -4.5, 4.5)
				if math.abs(pp.predPct or 0) >= 0.8 then
					local ratio = math.clamp(math.abs(actualPct) / math.max(0.5, math.abs(pp.predPct)), 0.45, 1.55)
					hs.scaleFactor = math.clamp(hs.scaleFactor * 0.88 + ratio * 0.12, 0.50, 1.45)
				end

				if not learningDb.predHistory[hKey] then learningDb.predHistory[hKey] = {} end
				local hist = learningDb.predHistory[hKey]
				hist[#hist + 1] = {
					ts = nowSec, key = pp.key, name = pp.name, predPct = pp.predPct, actualPct = actualPct,
					dirHit = dirHit, err = math.abs(err), pat = pp.pattern,
				}
				while #hist > 45 do table.remove(hist, 1) end
				evaluated += 1

				if (hs.n % 12) == 0 then
					local acc = math.floor((hs.dirHits / hs.n) * 100 + 0.5)
					Algo.PushPatternInsight(learningDb, "PRED_CAL",
						string.format("[%s] Pred Calibrated: %d%% Dir Acc | Err %.2f%% | Scale %.2fx", hKey, acc, hs.emaAbsErr, hs.scaleFactor),
						string.format("Evaluated %d live %s outcomes; adjusted bias %+.2f%%", hs.n, hKey, hs.biasPct),
						acc >= 60 and "GOOD" or "INFO")
				end
			end
		end
	end
	return evaluated
end

-- ============================================================================
-- 6. 30% Similarity Clustering + Multi-Stock Chart Data Builder
-- ============================================================================
function Algo.BuildChartSeriesAndClusters(marketStats: { [string]: any }, allRows: { any }, opts: any): ( { any }, any )
	opts = opts or {}
	local scope = opts.scope or "ALL" -- "ALL" | "STOCK" | "RARITY" | "CATEGORY"
	local rarFilter = opts.rarity or "ALL"
	local catFilter = opts.category or "ALL"
	local search = string.lower(tostring(opts.search or ""))
	local focusKey = opts.focusKey
	local intervalSec = tonumber(opts.intervalSec) or 1
	local enableCluster = (opts.clusterEnabled ~= false)
	local simThresh = tonumber(opts.similarityThresh) or 0.30
	local maxBars = math.clamp(tonumber(opts.maxBars) or 28, 8, 48)

	local byTag = {}
	for _, r in ipairs(allRows or {}) do byTag[r.tag] = r end

	local candidates = {}
	for tag, st in pairs(marketStats or {}) do
		if type(st) == "table" and type(st.movementEvents) == "table" and #st.movementEvents >= 1 then
			local r = byTag[tag]
			local rarity = st.rarity or (r and r.rarity) or "COMMON"
			local cat = st.category or (r and r.category) or "ITEMS"
			local name = (r and r.name) or st.key
			local pass = true
			if scope == "STOCK" and focusKey and st.key ~= focusKey then pass = false end
			if (scope == "RARITY" or rarFilter ~= "ALL") and rarFilter ~= "ALL" and rarity ~= rarFilter then pass = false end
			if (scope == "CATEGORY" or catFilter ~= "ALL") and catFilter ~= "ALL" and cat ~= catFilter then pass = false end
			if search ~= "" and not string.find(string.lower(name), search, 1, true) and not string.find(string.lower(st.key), search, 1, true) then pass = false end

			if pass then
				candidates[#candidates + 1] = {
					tag = tag, key = st.key, name = name, rarity = rarity, category = cat,
					rarCol = (r and r.rarCol) or Algo.RARITY_COLORS[rarity] or Color3.fromRGB(238, 190, 74),
					demand = st.demandScore or 0, ask = st.ask or 0, bid = st.bid or 0, mkt = st.market or 0,
					listed = st.listed or 0, ind = r and r.ind or nil, row = r, events = st.movementEvents,
				}
			end
		end
	end

	table.sort(candidates, function(a, b)
		local aF = (focusKey and a.key == focusKey) and 1 or 0
		local bF = (focusKey and b.key == focusKey) and 1 or 0
		if aF ~= bF then return aF > bF end
		if #a.events ~= #b.events then return #a.events > #b.events end
		return (a.demand or 0) > (b.demand or 0)
	end)

	-- Aggregate movement-only events by bucket (1s raw events, 60s, or 300s)
	local rawSeries = {}
	local maxInspect = math.min(#candidates, 36)
	for i = 1, maxInspect do
		local c = candidates[i]
		local evs = c.events
		local blocks = {}
		if intervalSec <= 1 then
			local startIdx = math.max(1, #evs - maxBars + 1)
			for j = startIdx, #evs do
				local e = evs[j]
				blocks[#blocks + 1] = { t = e.t, o = e.o, h = e.h, l = e.l, c = e.c, listed = e.listed }
			end
		else
			local bucketMap, bucketOrder = {}, {}
			for _, e in ipairs(evs) do
				local bk = math.floor((e.t or 0) / intervalSec) * intervalSec
				local b = bucketMap[bk]
				if not b then
					b = { t = bk, o = e.o, h = e.h, l = e.l, c = e.c, listed = e.listed }
					bucketMap[bk] = b; bucketOrder[#bucketOrder + 1] = b
				else
					b.h = math.max(b.h, e.h); b.l = math.min(b.l, e.l); b.c = e.c; b.listed = e.listed
				end
			end
			local sIdx = math.max(1, #bucketOrder - maxBars + 1)
			for j = sIdx, #bucketOrder do blocks[#blocks + 1] = bucketOrder[j] end
		end

		if #blocks >= 1 then
			local basePx = math.max(1, blocks[1].o > 0 and blocks[1].o or blocks[1].c)
			local normPts, pctBlocks = {}, {}
			for _, b in ipairs(blocks) do
				local cPct = ((b.c - basePx) / basePx) * 100
				local oPct = ((b.o - basePx) / basePx) * 100
				local hPct = ((b.h - basePx) / basePx) * 100
				local lPct = ((b.l - basePx) / basePx) * 100
				normPts[#normPts + 1] = cPct
				pctBlocks[#pctBlocks + 1] = { o = oPct, h = hPct, l = lPct, c = cPct, rawC = b.c, listed = b.listed, t = b.t }
			end
			rawSeries[#rawSeries + 1] = {
				tag = c.tag, key = c.key, name = c.name, rarity = c.rarity, category = c.category,
				color = c.rarCol, ask = c.ask, bid = c.bid, mkt = c.mkt, listed = c.listed,
				demand = c.demand, row = c.row, ind = c.ind, normPts = normPts, pctBlocks = pctBlocks,
				lastPct = normPts[#normPts], isCluster = false, members = { c },
			}
		end
	end

	-- 30% Similarity Clustering (combine stocks whose normalized trajectories move within <= 30%)
	local plotted = {}
	if not enableCluster or scope == "STOCK" or #rawSeries <= 1 then
		plotted = rawSeries
	else
		local used = {}
		for i = 1, #rawSeries do
			if not used[i] then
				local base = rawSeries[i]
				used[i] = true
				local clusterMembers = { base }
				local isFocus = (focusKey and base.key == focusKey)
				if not isFocus then
					for j = i + 1, #rawSeries do
						local other = rawSeries[j]
						if not used[j] and not (focusKey and other.key == focusKey) then
							local nA, nB = #base.normPts, #other.normPts
							local mLen = math.min(nA, nB)
							if mLen >= 2 then
								local diffSum, scaleSum = 0, 0
								for k = 1, mLen do
									local va = base.normPts[nA - mLen + k]
									local vb = other.normPts[nB - mLen + k]
									diffSum += math.abs(va - vb)
									scaleSum += math.max(1.5, math.abs(va), math.abs(vb))
								end
								local relDist = diffSum / math.max(1e-6, scaleSum)
								if relDist <= simThresh then
									used[j] = true
									clusterMembers[#clusterMembers + 1] = other
								end
							end
						end
					end
				end

				if #clusterMembers == 1 then
					plotted[#plotted + 1] = base
				else
					-- Combine cluster curves into averaged representative curve/blocks
					local rep = table.clone(base)
					rep.isCluster = true
					rep.members = {}
					for _, m in ipairs(clusterMembers) do rep.members[#rep.members + 1] = m end
					rep.name = string.format("%s (+%d sim)", base.name:sub(1, 11), #clusterMembers - 1)
					local minPts = #base.normPts
					for _, m in ipairs(clusterMembers) do if #m.normPts < minPts then minPts = #m.normPts end end
					local avgNorm, avgBlocks = {}, {}
					for k = 1, minPts do
						local sumC, sumO, sumH, sumL, sumLst = 0, 0, 0, 0, 0
						for _, m in ipairs(clusterMembers) do
							local idx = #m.pctBlocks - minPts + k
							local blk = m.pctBlocks[idx]
							sumC += blk.c; sumO += blk.o; sumH += blk.h; sumL += blk.l; sumLst += (blk.listed or 0)
						end
						local cnt = #clusterMembers
						avgNorm[k] = sumC / cnt
						avgBlocks[k] = {
							o = sumO / cnt, h = sumH / cnt, l = sumL / cnt, c = sumC / cnt,
							rawC = base.pctBlocks[#base.pctBlocks - minPts + k].rawC,
							listed = math.floor(sumLst / cnt), t = base.pctBlocks[#base.pctBlocks - minPts + k].t,
						}
					end
					rep.normPts = avgNorm; rep.pctBlocks = avgBlocks; rep.lastPct = avgNorm[#avgNorm] or 0
					plotted[#plotted + 1] = rep
				end
			end
			if #plotted >= 14 then break end
		end
	end

	-- Compute aggregate technical overlay on primary / average plotted curve
	local avgPts, volPts = {}, {}
	local maxP = 0
	for _, s in ipairs(plotted) do if #s.normPts > maxP then maxP = #s.normPts end end
	for k = 1, maxP do
		local sumV, cntV, sumLst = 0, 0, 0
		for _, s in ipairs(plotted) do
			local idx = k - (maxP - #s.normPts)
			if idx >= 1 and idx <= #s.normPts then
				sumV += s.normPts[idx]; cntV += 1
				sumLst += (s.pctBlocks[idx] and s.pctBlocks[idx].listed or 0)
			end
		end
		avgPts[k] = (cntV > 0) and (sumV / cntV) or 0
		volPts[k] = sumLst
	end

	local emaFast, emaSlow, bbHi, bbLo = {}, {}, {}, {}
	local ef, es = avgPts[1] or 0, avgPts[1] or 0
	local srHi, srLo = -999, 999
	for k = 1, #avgPts do
		local v = avgPts[k]
		if v > srHi then srHi = v end
		if v < srLo then srLo = v end
		ef = (k == 1) and v or (v * 0.4 + ef * 0.6)
		es = (k == 1) and v or (v * 0.2 + es * 0.8)
		emaFast[k] = ef; emaSlow[k] = es
		local mean, sq, cnt = 0, 0, 0
		for w = math.max(1, k - 5), k do mean += avgPts[w]; cnt += 1 end
		mean /= math.max(1, cnt)
		for w = math.max(1, k - 5), k do sq += (avgPts[w] - mean) ^ 2 end
		local sd = math.max(0.8, math.sqrt(sq / math.max(1, cnt)))
		bbHi[k] = mean + 1.8 * sd; bbLo[k] = mean - 1.8 * sd
	end
	local aggRsi = calcRSIAndPrev(avgPts, 6)

	local meta = {
		rawCount = #rawSeries, plottedCount = #plotted,
		emaFast = emaFast, emaSlow = emaSlow, bbHi = bbHi, bbLo = bbLo,
		volPts = volPts, srHi = (srHi > -900) and srHi or 0, srLo = (srLo < 900) and srLo or 0,
		aggRsi = aggRsi,
	}
	return plotted, meta
end

-- ============================================================================
-- 7. Sector Pulse, Focused Map & Adaptive Speed Policy
-- ============================================================================
function Algo.ClassifyThought(st: any, ind: any, fairRef: number, hot: boolean, netOk: boolean, isTrap: boolean?): (string, Color3, string, boolean)
	local listed, ask, bid, churn = st.listed or 0, st.ask or 0, st.bid or 0, st.churnPerHr or 0
	if isTrap then return "ILLIQUID TRAP", Color3.fromRGB(240, 82, 92), "Suspicious spike or 0-Bid 1-listing trap", true
	elseif bid > 0 and ask > 0 and bid > ask and netOk then return "INSTANT WIN", Color3.fromRGB(56, 230, 140), "Top Buyer > Cheapest Ask!", false
	elseif listed == 0 and ask == 0 then return "NO SUPPLIES", Color3.fromRGB(190, 130, 255), "Zero listings — avoid buying", true
	elseif ind.squeeze then return "SUPPLY SQUEEZE", Color3.fromRGB(255, 212, 84), "Supply dropping while Ask climbs!", false
	elseif ind.bottomReversal then return "BOTTOM REVERSAL", Color3.fromRGB(56, 230, 165), "Oversold dip hooking upward!", false
	elseif ind.isDropping or (ind.rsi < 28 and ind.slopePctMin < -1.0 and listed >= 12) then return "PRICE DROPPING", Color3.fromRGB(255, 148, 68), "Sellers dumping cheaper — waiting", true
	elseif ind.rsi > 78 and ind.pctB > 0.95 then return "OVERPRICED SPIKE", Color3.fromRGB(240, 92, 96), "Recent price spike — skipping", true
	elseif ask > 0 and fairRef > 0 and (ask <= fairRef * 0.85 or ind.zScore <= -1.35) and not ind.isDropping then return "CHEAP DEAL", Color3.fromRGB(72, 220, 140), "Below TWAP/Market range", false
	elseif (hot or churn >= 8 or (st.demandScore or 0) >= 52) and ind.atrPct <= 9.5 and netOk then return "HOT & STEADY", Color3.fromRGB(90, 215, 145), "High steady demand & smooth flips", false
	elseif (hot or churn >= 5) and ind.atrPct > 9.5 then return "FAST • SWINGING", Color3.fromRGB(255, 206, 74), "Fast with wider price swings", false
	elseif listed > 0 and listed <= 14 and churn < 5 and (st.demandScore or 0) >= 20 then return "RARE • SLOW SELL", Color3.fromRGB(95, 175, 255), "Scarce supply; slower hold", false
	else return "OVERSUPPLIED", Color3.fromRGB(240, 92, 96), "Oversupplied or stagnant — avoided", true end
end

function Algo.AvoidRoundWall(price: number, isBuy: boolean): number
	if price < 2000 then return price end
	local mag = 10 ^ math.max(2, math.floor(math.log10(price)) - 1)
	if (price % mag) == 0 then return isBuy and (price + math.max(1, math.floor(mag * 0.01))) or (price - 1) end
	return price
end

function Algo.AggregateMarketPulse(marketStats: { [string]: any }, allCells: { any }): any
	local byRarity, byCategory = {}, {}
	for _, r in ipairs(Algo.RARITY_LIST) do byRarity[r] = { count = 0, demandSum = 0, avgDemand = 0 } end
	for _, c in ipairs(Algo.CATEGORY_LIST) do byCategory[c] = { count = 0, demandSum = 0, avgDemand = 0 } end
	local totalDemand, totalCells, totalUnitsHr, bpSum, bpCnt = 0, 0, 0, 0, 0
	for _, st in pairs(marketStats or {}) do
		local r, cat, d, u = st.rarity or "COMMON", st.category or "ITEMS", st.demandScore or 0, st.unitsBoughtPerHr or 0
		totalDemand += d; totalCells += 1; totalUnitsHr += u
		if st.buyPressurePct then bpSum += st.buyPressurePct; bpCnt += 1 end
		if byRarity[r] then byRarity[r].count += 1; byRarity[r].demandSum += d end
		if byCategory[cat] then byCategory[cat].count += 1; byCategory[cat].demandSum += d end
	end
	local hotR, hotRV, hotC, hotCV = "LEGENDARY", -1, "ITEMS", -1
	for r, d in pairs(byRarity) do d.avgDemand = (d.count > 0) and (d.demandSum / d.count) or 0; if d.avgDemand > hotRV and d.count > 0 then hotRV = d.avgDemand; hotR = r end end
	for c, d in pairs(byCategory) do d.avgDemand = (d.count > 0) and (d.demandSum / d.count) or 0; if d.avgDemand > hotCV and d.count > 0 then hotCV = d.avgDemand; hotC = c end end
	return { byRarity = byRarity, byCategory = byCategory, hottestRarity = hotR, hottestCategory = hotC, avgDemand = (totalCells > 0) and math.floor(totalDemand / totalCells) or 0, totalUnitsHr = math.floor(totalUnitsHr), globalBuyPressure = (bpCnt > 0) and math.floor(bpSum / bpCnt) or 50 }
end

function Algo.SelectFocusedMapCells(rankedOpps: { any }, allRows: { any }, activeOffers: { any }, maxCount: number?): { any }
	local cap, byKey, out, seen = maxCount or 9, {}, {}, {}
	for _, r in ipairs(allRows or {}) do if not byKey[r.key] or r.scorePerHr > byKey[r.key].scorePerHr then byKey[r.key] = r end end
	local function addCell(row: any, role: string)
		if not row or seen[row.tag] or #out >= cap then return end
		seen[row.tag] = true; local c = table.clone(row); c.mapRole = role; out[#out + 1] = c
	end
	for _, off in ipairs(activeOffers or {}) do local r = byKey[off.ItemKey]; if r then addCell(r, off.Side == "sell" and "HOLDING SELL" or "OPEN BUY") end end
	for _, c in ipairs(rankedOpps or {}) do addCell(c, c.strategyTag or c.actionLabel or "TARGET"); if #out >= cap then break end end
	return out
end

-- ============================================================================
-- TURBO: fast flips on high-volume stacks (no confidence gate)
-- buyWait / sellWait are seconds; minRoi is NET % after sale tax and listing fees
-- PROFIT and SAFE are not listed here, so they keep their patient behaviour
-- ============================================================================
Algo.TURBO = {
	REACTIVE_FAST = { buyWait = 3,  sellWait = 20,  minRoi = 0.5 },
	SCALPER       = { buyWait = 6,  sellWait = 30,  minRoi = 0.5 },
	OVERDRIVE     = { buyWait = 10, sellWait = 45,  minRoi = 0.5 },
	STEADY_FAST   = { buyWait = 20, sellWait = 60,  minRoi = 0.5 },
	SNIPER        = { buyWait = 30, sellWait = 120, minRoi = 2.0 },
}

-- price we can realistically resell at: never trusts a single spike
function Algo.FairExit(st: any): number
	local v = {}
	local ev = st.movementEvents or {}
	for i = math.max(1, #ev - 19), #ev do
		local m = tonumber(ev[i].mkt) or 0
		if m > 0 then v[#v + 1] = m end
	end
	table.sort(v)
	local med = (#v > 0) and v[(#v + 1) // 2] or 0
	local mkt = tonumber(st.market) or 0
	local exit = (med > 0 and mkt > 0) and math.min(med, mkt) or math.max(med, mkt)
	if exit <= 0 then exit = tonumber(st.recent) or 0 end
	local guide = tonumber(st.guide) or 0
	if guide > 0 and exit > 0 then exit = math.min(exit, math.floor(guide * 1.15)) end
	return exit
end

-- three price steps down in a row, the last one under 60 s ago
function Algo.Falling(st: any): boolean
	local ev = st.movementEvents or {}
	local steps, last, changedAt = 0, nil, 0
	for i = #ev, 1, -1 do
		local c = tonumber(ev[i].c) or 0
		if last == nil then
			last = c
		elseif c ~= last then
			if c < last then return false end
			if steps == 0 then changedAt = tonumber(ev[i + 1].t) or 0 end
			steps += 1; last = c
			if steps >= 3 then break end
		end
	end
	return steps >= 3 and (os.time() - changedAt) < 60
end

-- unit price that nets `roiPct` after tax, this listing's fee and fees already paid
function Algo.NeedPrice(cost: number, qty: number, info: any, ex: any?, ctx: any, roiPct: number, feePaid: number?): number
	local fees = ctx.getSellFee(info, qty, ex) + (feePaid or 0)
	return math.ceil((cost * qty * (1 + roiPct / 100) + fees) / (qty * (1 - ctx.getTaxRate(ex))))
end

-- nil = the price collapsed: keep the stock in the bag and wait (no fee, no slot used)
function Algo.TurboSellPrice(cost: number, qty: number, info: any, st: any?, ex: any?, ctx: any, roiPct: number, feePaid: number?): (number?, string)
	local need = Algo.NeedPrice(cost, qty, info, ex, ctx, roiPct, feePaid)
	if not st then return need, "LIST_TARGET" end
	local ask, bid, exit = tonumber(st.ask) or 0, tonumber(st.bid) or 0, Algo.FairExit(st)
	if bid >= need then return bid, "TAKE_EXACT_BID" end
	if exit > 0 and need > exit * 1.05 then return nil, "WAIT_PRICE_RECOVERY" end
	local price = (ask > 1) and (ask - 1) or exit
	if exit > 0 then price = math.min(price, exit) end
	return math.max(price, need), "LIST_TARGET"
end

-- reserve stock is only sold into a real rise
function Algo.ReservePrice(cost: number, qty: number, info: any, st: any, ex: any?, ctx: any, gainPct: number): number?
	local need = Algo.NeedPrice(cost, qty, info, ex, ctx, gainPct, 0)
	local ask, bid, mkt = tonumber(st.ask) or 0, tonumber(st.bid) or 0, tonumber(st.market) or 0
	if bid >= need then return bid end
	if mkt >= need and ask > need then return ask - 1 end
	return nil
end

function Algo.TurboCandidate(row: any, st: any, info: any, ex: any?, pol: any, memCfg: any, ctx: any, remLimit: number): (any?, string?)
	if info.Kind ~= "fungible" or info.FeeClass == "unit" then return nil, "turbo trades stacks only" end
	local ask, bid, listed = tonumber(st.ask) or 0, tonumber(st.bid) or 0, tonumber(st.listed) or 0
	if ask <= 0 or listed <= 0 then return nil, "nothing listed" end
	if Algo.Falling(st) then return nil, "price still falling: waiting for it to settle" end

	local sold = tonumber(st.unitsBoughtPerHr) or 0
	local capPct = math.min(pol.maxPctPerSlot or 25, tonumber(memCfg.maxItemPct) or 25)
	local spend = (ctx.usableBudget or 0) * capPct / 100
	-- bulk: scales with budget, limited by supply and by about 10 minutes of sales
	local qty = math.floor(math.min(spend / ask, listed, math.max(5, sold / 6), remLimit, tonumber(memCfg.turboMaxQty) or 500))
	if qty < 1 then return nil, "one unit is above the per-item budget" end

	local exit = Algo.FairExit(st)
	if bid >= Algo.NeedPrice(ask, qty, info, ex, ctx, pol.turbo.minRoi, 0) then exit = bid end
	if exit <= 0 then return nil, "no price history yet" end
	local net, fee, tax = ctx.calcNetProfit(ask, exit, qty, info, ex)
	if net <= 0 or net < ask * qty * pol.turbo.minRoi / 100 then
		return nil, string.format("needs resale at %d or more to clear tax and fee", Algo.NeedPrice(ask, qty, info, ex, ctx, pol.turbo.minRoi, 0))
	end

	local cand = table.clone(row)
	cand.qty = qty; cand.action = "SNIPE"; cand.strategyTag = "TURBO"; cand.actionLabel = "TURBO BUY"
	cand.insurance = { score = 100, insured = true, reason = "Turbo" }
	cand.buyPrice = ask; cand.sellPrice = exit; cand.netProfit = net; cand.fee = fee; cand.tax = tax
	cand.roiPct = net / (ask * qty) * 100; cand.pFill = 1; cand.estCycleSec = pol.turbo.sellWait; cand.isSlow = false
	-- highest exchange rate and supply first, then size of the profit
	cand.scorePerHr = (sold + (tonumber(st.churnPerHr) or 0) + 1) * math.log(2 + listed) * math.log(2 + net)
	cand.maxAllowedSpend = math.max(spend, ask * qty)
	return cand, nil
end

function Algo.ComputeAdaptivePolicy(pd: any, ex: any, memCfg: any, learningDb: any, marketPulse: any?, actSum: any?): any
	memCfg = memCfg or {}
	local liquid = tonumber(pd and pd.gems) or 0
	local manualCap = tonumber(memCfg.manualGemBudget) or 0
	local sesNet = tonumber(learningDb and learningDb.sessionNetCache) or 0
	local compCap = (manualCap > 0 and memCfg.compoundBudget == true) and math.max(manualCap, manualCap + math.max(0, sesNet)) or manualCap
	local effCap = (compCap > 0) and compCap or liquid
	local slotCap, slotsUsed = (ex and tonumber(ex.SlotCap)) or 3, (ex and tonumber(ex.SlotsUsed)) or 0
	local freeSlots = math.max(0, slotCap - slotsUsed)

	local ledger = (learningDb and type(learningDb.ledger) == "table") and learningDb.ledger or {}
	local recentLosses = 0
	for i = math.max(1, #ledger - 4), #ledger do if ledger[i] and (ledger[i].buy or 0) > 0 and (ledger[i].net or 0) < 0 then recentLosses += 1 end end

	local speedMode = Algo.SPEED_CONFIG[memCfg.speedMode or ""] and memCfg.speedMode or "ADAPTIVE"
	local speedCfg = Algo.SPEED_CONFIG[speedMode]

	local rawMode = memCfg.mode or "OVERDRIVE"
	local resolvedMode = rawMode
	local globBP = (marketPulse and marketPulse.globalBuyPressure) or 50
	local tradesPerMin = (actSum and actSum.tradesPerMin) or 1.0
	if rawMode == "AUTO" then
		if speedMode == "HOURLY" then resolvedMode = "PROFIT"
		elseif recentLosses >= 3 then resolvedMode = "STEADY_FAST"
		else resolvedMode = "REACTIVE_FAST" end
	end

	local preset = Algo.GetEffectivePreset(resolvedMode, learningDb)
	local allowHighFee = (liquid >= 500000)
	local reserveFloor = math.clamp(math.floor(liquid * 0.06), 2000, allowHighFee and 60000 or 18000)
	local maxPctPerSlot = preset.maxBudgetPct or math.clamp(math.floor(100 / math.max(2, slotCap)), 18, 42)
	if recentLosses >= 2 then maxPctPerSlot = math.min(maxPctPerSlot, 22) end

	-- Speed Horizon overrides ROI floor, cushion, TTL & timer aggressiveness cleanly!
	local minRoi = preset.minRoiPct
	local cushion = preset.undercutCushion
	local bidTtlSec = preset.bidTtlSec
	if speedMode == "MINUTES" then
		minRoi = 1.0; cushion = speedCfg.cushion; bidTtlSec = speedCfg.bidTtlSec
	elseif speedMode == "HALF_HOUR" then
		minRoi = math.min(minRoi, speedCfg.minRoiPct); cushion = speedCfg.cushion; bidTtlSec = speedCfg.bidTtlSec
	elseif speedMode == "HOURLY" then
		minRoi = math.max(minRoi, speedCfg.minRoiPct); cushion = speedCfg.cushion; bidTtlSec = speedCfg.bidTtlSec
	elseif speedMode == "ADAPTIVE" then
		if tradesPerMin >= 2.5 and globBP >= 55 then minRoi = math.max(1.5, minRoi - 3.0)
		elseif tradesPerMin < 0.4 or globBP <= 38 then minRoi = math.max(minRoi, 6.0)
		else minRoi = math.min(minRoi, 3.0) end
	end
	if recentLosses >= 2 and speedMode ~= "MINUTES" then minRoi += 3 end

	local minConf = preset.minConfidence or 56
	if speedMode == "MINUTES" then minConf = math.max(minConf, 60) end
	if memCfg.strictConfidence then minConf = math.max(minConf, 68) end

	local slotPressure = math.clamp(slotsUsed / math.max(1, slotCap), 0, 1)
	local pol = {
		rawMode = rawMode, resolvedMode = resolvedMode, speedMode = speedMode, speedCfg = speedCfg,
		tradingAllowed = (speedMode ~= "NONE"),
		preset = preset, effCap = effCap, compCap = compCap,
		reserveFloor = reserveFloor, maxPctPerSlot = maxPctPerSlot, minRoiPct = minRoi, minConfidence = minConf,
		allowHighFee = allowHighFee, slotPressure = slotPressure, hourBoost = Algo.GetHourlyLiquidityFactor(learningDb, os.time()),
		tLiqMin = (slotsUsed >= slotCap) and math.max(10, math.floor(preset.tLiqMin * 0.78)) or preset.tLiqMin,
		maxStopLossPct = preset.maxStopLossPct, sessionStopPct = 14, maxListed = preset.maxListed,
		bidDisc = preset.bidDisc, sellMult = preset.sellMult - (slotPressure * 0.02),
		snipeMaxRatio = (speedMode == "MINUTES") and 0.96 or preset.snipeMaxRatio,
		undercutCushion = cushion, bidTtlSec = bidTtlSec, reserveSlot = preset.reserveSlot, requireMarket = preset.requireMarket,
		allowDualSide = preset.allowDualSide and slotCap >= 4,
		exactOnly = (preset.exactOnly == true) or (memCfg.exactFastOnly == true),
		steadyOnly = (preset.steadyOnly == true), overdrive = (preset.overdrive == true),
		avoidEmptyAndFlooded = (memCfg.avoidEmptyAndFlooded ~= false),
		allowOppGrab = (memCfg.allowOppGrab ~= false),
		globalBuyPressure = globBP, tradesPerMin = tradesPerMin,
	}
	local turbo = Algo.TURBO[resolvedMode]
	if turbo then
		pol.turbo = turbo
		pol.minRoiPct = turbo.minRoi; pol.minConfidence = 0; pol.bidTtlSec = turbo.buyWait
		pol.avoidEmptyAndFlooded = false; pol.exactOnly = false; pol.steadyOnly = false; pol.requireMarket = false
		pol.allowDualSide = true; pol.reserveSlot = 0; pol.allowOppGrab = false
	end
	return pol
end

local function computeKellyFraction(pWin: number, profitGems: number, riskGems: number, maxCapFrac: number): number
	if profitGems <= 0 or riskGems <= 0 then return math.min(0.14, maxCapFrac) end
	local b = profitGems / riskGems
	return math.clamp(((pWin * b - (1 - pWin)) / math.max(0.05, b)) * 0.35, math.min(0.10, maxCapFrac), maxCapFrac)
end

function Algo.PickBestSellPrice(buyPrice: number, qty: number, info: any, st: any, ex: any?, ctx: any, pol: any, fallbackTarget: number, isInvSell: boolean?, perf: any?): (number?, string, number)
	local ask, bid, mkt = st and (tonumber(st.ask) or 0) or 0, st and (tonumber(st.bid) or 0) or 0, st and (tonumber(st.market) or 0) or 0
	if pol and pol.turbo and not isInvSell and buyPrice > 0 and ctx then
		local price, why = Algo.TurboSellPrice(buyPrice, qty, info, st, ex, ctx, pol.turbo.minRoi, 0)
		return price, why, qty
	end
	local floorRoi = math.max(0.8, (pol and pol.minRoiPct or 4) * 0.70)
	if bid > 0 and ctx and ctx.calcNetProfit then
		local probeQty = (info and info.Kind == "fungible" and qty > 2) and math.min(2, qty) or qty
		local bidNet = ctx.calcNetProfit(buyPrice, bid, probeQty, info, ex)
		local roi = (buyPrice > 0) and (bidNet / math.max(1, buyPrice * probeQty) * 100) or 100
		if bidNet > 0 and (isInvSell or roi >= floorRoi) then
			return bid, "TAKE_EXACT_BID", probeQty
		end
	end
	if pol and pol.exactOnly and ctx and ctx.calcNetProfit then
		if ask > 0 and (isInvSell or ctx.calcNetProfit(buyPrice, ask, qty, info, ex) > 0) then return ask, "EXACT_ASK", qty end
		if mkt > 0 and (isInvSell or ctx.calcNetProfit(buyPrice, mkt, qty, info, ex) > 0) then return mkt, "EXACT_MKT", qty end
		return nil, "WAIT_PROFITABLE_PRICE", qty
	end
	local sBias = (perf and tonumber(perf.sellBias)) or 0
	local adjTarget = math.max(1, math.floor(fallbackTarget * (1 + sBias)))
	if buyPrice > 0 and not isInvSell and ctx and ctx.calcNetProfit then
		local minMult = (pol and pol.speedMode == "MINUTES") and 1.01 or 1.03
		local minProfitSell = math.ceil(((buyPrice * qty * minMult) + ctx.getSellFee(info, qty, ex)) / (math.max(1, qty) * (1 - ctx.getTaxRate(ex))))
		adjTarget = math.max(adjTarget, minProfitSell)
	end
	return adjTarget, "LIST_TARGET", qty
end

-- ============================================================================
-- 8. Market Cell Analyzer (Speed Horizons, Insurance, Predictions & Suggestions)
-- ============================================================================
function Algo.AnalyzeMarketCell(tag: string, st: any, ex: any?, pol: any, memCfg: any, learningDb: any, ctx: any): (any?, any?)
	if type(st) ~= "table" or type(st.key) ~= "string" then return nil, nil end
	local info = ctx.parseKey(st.key); if not info then return nil, nil end
	memCfg = memCfg or {}

	local ask, bid, mkt, rec, gui = tonumber(st.ask) or 0, tonumber(st.bid) or 0, tonumber(st.market) or 0, tonumber(st.recent) or 0, tonumber(st.guide) or 0
	local listed, forSale, demandScore = tonumber(st.listed) or 0, tonumber(st.forSale) or 0, tonumber(st.demandScore) or 0
	local churnPerHr, unitsBoughtPerHr, gemVolPerHr = tonumber(st.churnPerHr) or 0, tonumber(st.unitsBoughtPerHr) or 0, tonumber(st.gemVolPerHr) or 0
	local hoursSupply, buyPressurePct = tonumber(st.hoursSupply) or 0, tonumber(st.buyPressurePct) or 50
	local gVal, lVal = tonumber(st.g) or 0, tonumber(st.l) or 0
	local staleAgeSec = math.max(0, os.time() - (tonumber(st.updatedAt) or os.time()))

	local rarity, rarCol = Algo.ResolveRarity(info, ctx.PetsMod, ctx.EquipMod, ctx.DefsMod, ctx.MetaMod)
	local category = Algo.ResolveCategory(info); local catCol = Algo.CATEGORY_COLORS[category] or Color3.fromRGB(220, 226, 240)
	local hot = Algo.IsHot(st.key, info)
	local priorRef = (Algo.GetOnlinePrior(info) > 0) and Algo.GetOnlinePrior(info) or (ctx.getStaticGuide and ctx.getStaticGuide(st.key) or 0)
	local liveRef = (mkt > 0 and mkt) or (rec > 0 and rec) or (gui > 0 and gui) or ((tonumber(st.emaMarket) or 0) > 0 and tonumber(st.emaMarket)) or 0
	local fairRef = (liveRef > 0) and liveRef or ctx.getBatchGuide(st.key, info.Kind, gVal)
	if fairRef <= 0 and info.Kind == "fungible" and priorRef > 0 then fairRef = (ask > 0 and listed >= 25) and math.min(ask, priorRef) or math.floor(priorRef * 0.70) end
	if fairRef <= 0 and ask > 0 then fairRef = ask end

	local ind = Algo.ComputeIndicators(st, math.max(1, fairRef))
	local anchorFair = (ind.twapFair > 0 and liveRef > 0) and math.floor(0.60 * fairRef + 0.40 * ind.twapFair) or fairRef

	local isTrap = false
	if priorRef > 0 and mkt > (priorRef * 2.2) and churnPerHr < 6 then
		anchorFair = math.min(anchorFair, math.floor(priorRef * 1.35))
		isTrap = true
	end
	if listed == 1 and bid == 0 and (st.samples or 0) >= 3 and (os.time() - (st.firstSeenAt or os.time())) >= 1200 then
		isTrap = true
	end

	local xGradeTag = nil
	if info.Kind == "graded" and gVal >= 4 and ctx.getBaseStat then
		local st0 = ctx.getBaseStat(st.key); local ask0 = st0 and (tonumber(st0.ask) or 0) or 0
		if ask > 0 and ask0 > 0 and listed <= 15 and ask <= math.floor(ask0 * 1.45) and anchorFair >= ask * 1.20 then xGradeTag = "X-GRADE" end
	end

	local perf = ctx.getPerf(st.key)
	local confidence = Algo.ComputeEntryConfidence(st, info, ind, perf, anchorFair)
	local pred1m = Algo.ComputeMarketPrediction(st, ind, learningDb, "1m")

	local totalTrades = (perf.sellFills or 0) + (perf.sellLiqs or 0)
	local itemWR = ((perf.sellFills or 0) + 2.0) / (totalTrades + 3.5)
	local maxSlotCapFrac = (pol.maxPctPerSlot or 35) / 100
	local remLimit, groupCap = ctx.getRemainingGroupLimit(info, ex)
	local sigma = math.clamp(ind.atrPct / 100, 0.02, 0.25)
	local reservationPrice = math.max(1, math.floor(anchorFair - (pol.slotPressure or 0) * ((pol.preset and pol.preset.gammaRisk) or 0.26) * (sigma ^ 2) * anchorFair * 6))

	-- [STEADY SIZING] liquid, calm stackables are bought in bulk so the flat fee is spread out
	local steadyCap = 0
	if info.Kind == "fungible" and info.FeeClass ~= "unit" and memCfg.steadySizing ~= false
		and not isTrap and not ind.isDropping and not ind.supplyRising
		and ind.atrPct <= 6 and churnPerHr >= 10 and listed >= 10 then
		steadyCap = math.floor(math.min(tonumber(memCfg.steadyMaxQty) or 30, churnPerHr * 0.5, listed))
	end

	local function pickBundleQty(unitBuy: number, isInstant: boolean, allocFrac: number): number
		if info.Kind ~= "fungible" or info.FeeClass == "unit" or unitBuy <= 0 then return 1 end
		local afford = math.max(1, math.floor(math.max(1000, math.floor((ctx.usableBudget or 0) * allocFrac)) / unitBuy))
		if steadyCap > 1 then
			-- still limited by the per-slot share of budget and the game's group limit
			local spend = (ctx.usableBudget or 0) * maxSlotCapFrac * 0.75
			if (perf.consecLoss or 0) >= 1 then spend *= 0.5 end
			return math.max(1, math.min(steadyCap, math.floor(spend / unitBuy), remLimit))
		end
		local fastCap = (st.key == "stack:ekey") and 15 or ((st.key == "stack:egg" or st.key == "stack:mtoken") and 5 or 8)
		local liqCap = isInstant and math.max(1, math.min(3, math.floor(math.max(1, listed) * 0.1))) or math.max(1, math.min(fastCap, math.floor(math.max(20, listed) * 0.05)))
		return math.clamp(math.min(afford, math.max(1, remLimit), liqCap), 1, fastCap)
	end

	local adjBidDisc = math.clamp(pol.bidDisc + (perf.bidBias or 0), 0.68, 0.91)
	local dispBuy = (ask > 0 and ask <= math.floor(anchorFair * 0.92)) and ask or math.max(1, math.floor(reservationPrice * adjBidDisc))
	local dispSell = (ask > 1 and listed >= 25) and (ask - 1) or math.max(dispBuy + 1, math.floor(reservationPrice * (pol.sellMult + (perf.sellBias or 0))))
	local dispQty = pickBundleQty(dispBuy, false, maxSlotCapFrac)
	local dispNet, dispFee, dispTax = ctx.calcNetProfit(dispBuy, dispSell, dispQty, info, ex)
	local dispRoi = (dispBuy > 0) and (dispNet / math.max(1, dispBuy * dispQty) * 100) or 0
	local _, dispEstSec = ctx.estimateSellTime(st, perf, dispSell, math.max(1, anchorFair), hot, pol.preset and pol.preset.timeScale or 1.0)
	local dispIns = Algo.ComputeTradeInsurance(st, ind, dispBuy, dispSell, dispNet, dispFee, confidence, pol.speedCfg)
	local dispScoreHr = (dispNet > 0) and ((dispNet * (demandScore / 100 + 0.25)) / math.max(dispEstSec / 3600, 0.05)) or 0
	local thought, thoughtCol, thoughtDesc, blockSnipe = Algo.ClassifyThought(st, ind, anchorFair, hot, dispNet > 0, isTrap)

	local marketRow = {
		tag = tag, key = st.key, name = info.Name, kind = info.Kind, feeClass = info.FeeClass,
		rarity = rarity, rarCol = rarCol, category = category, catCol = catCol, g = gVal, l = lVal, qty = dispQty, hot = hot,
		ask = ask, bid = bid, market = mkt, recent = rec, guide = gui, listed = listed, forSale = forSale, fairRef = anchorFair,
		demandScore = demandScore, demandLabel = st.demandLabel or "LOW", demandCol = st.demandCol or Color3.fromRGB(255, 148, 68),
		confidence = confidence, insurance = dispIns, pred1m = pred1m,
		unitsBoughtPerHr = unitsBoughtPerHr, gemVolPerHr = gemVolPerHr, hoursSupply = hoursSupply, churnPerHr = churnPerHr, buyPressurePct = buyPressurePct,
		thought = thought, thoughtCol = thoughtCol, thoughtDesc = thoughtDesc, ind = ind,
		buyPrice = dispBuy, sellPrice = dispSell, netProfit = dispNet, fee = dispFee, tax = dispTax, roiPct = dispRoi,
		estCycleSec = dispEstSec, scorePerHr = dispScoreHr, updatedAt = st.updatedAt or 0, stale = (staleAgeSec > 5400), xGrade = (xGradeTag ~= nil), isTrap = isTrap,
	}

	-- Check User Suggestions on this stock (Buy / Focus / Target)
	local userSugBuy, userSugFocus = false, false
	local sugBoost = 1.0
	local sugs = memCfg.userSuggestions
	if type(sugs) == "table" then
		for _, sg in ipairs(sugs) do
			if sg and sg.key == st.key and sg.active ~= false then
				if sg.action == "BUY" then userSugBuy = true; sugBoost = math.max(sugBoost, 1.45)
				elseif sg.action == "FOCUS" then userSugFocus = true; sugBoost = math.max(sugBoost, 1.25) end
			end
		end
	end

	if staleAgeSec > 5400 or isTrap or not pol.tradingAllowed then return marketRow, nil end
	if memCfg.rarityAllowBuy and memCfg.rarityAllowBuy[rarity] == false then return marketRow, nil end
	if memCfg.categoryAllow and memCfg.categoryAllow[category] == false then return marketRow, nil end
	if not pol.allowHighFee and (info.FeeClass == "unit" or info.FeeClass == "divine") then marketRow.blockReason = "listing fee too high for your gems"; return marketRow, nil end
	if remLimit <= 0 or os.time() < (perf.cooldownUntil or 0) then marketRow.blockReason = (remLimit <= 0) and "game group limit reached" or "cooling down after losses"; return marketRow, nil end
	if ask > 0 and priorRef > 0 and ask > (priorRef * 2.5) then marketRow.blockReason = "ask is over 2.5x its usual price"; return marketRow, nil end

	if pol.turbo then
		local cand, why = Algo.TurboCandidate(marketRow, st, info, ex, pol, memCfg, ctx, remLimit)
		marketRow.blockReason = why
		return marketRow, cand
	end

	local customTarget = memCfg.priceTargets and memCfg.priceTargets[st.key] or nil
	local targetMatched = (customTarget and customTarget.buyAt and ask > 0 and listed > 0 and ask <= customTarget.buyAt)

	local unitFee = ctx.getSellFee(info, 1, ex)
	local reqConf = (unitFee >= 10000) and math.max(pol.minConfidence or 56, 70) or (pol.minConfidence or 56)
	if userSugBuy or userSugFocus then reqConf = math.max(44, reqConf - 10) end
	if not targetMatched and confidence < reqConf then marketRow.blockReason = string.format("confidence %d, needs %d", confidence, reqConf); return marketRow, nil end

	if not targetMatched then
		if pol.avoidEmptyAndFlooded and (listed == 0 or thought == "NO SUPPLIES" or thought == "OVERSUPPLIED") then marketRow.blockReason = (listed == 0) and "nothing listed" or ("market looks " .. thought); return marketRow, nil end
		if pol.steadyOnly and (demandScore < 45 or ind.atrPct > 10.5 or thought == "FAST • SWINGING" or thought == "RARE • SLOW SELL") then marketRow.blockReason = "steady-only mode: demand too low or price too jumpy"; return marketRow, nil end
	end

	local minPrice = math.max(unitFee * 6, (pol.resolvedMode == "SAFE") and 8000 or 3500)
	if not targetMatched and (anchorFair <= 0 or anchorFair * math.max(1, steadyCap) < minPrice) then marketRow.blockReason = "order value too small for the fee"; return marketRow, nil end

	-- Speed-Aware ROI Floor (MINUTES allows 1.0% net profit!)
	local speedMode = pol.speedMode or "ADAPTIVE"
	local effMinRoi = pol.minRoiPct
	if speedMode ~= "MINUTES" and hot then
		effMinRoi = math.max(3.0, pol.minRoiPct - 2.0)
	end
	if groupCap and groupCap > 0 and (remLimit / groupCap) <= 0.20 then
		effMinRoi = math.max(effMinRoi, 14)
	end

	local hasDemandProof = (bid > 0) or (mkt > 0 and rec > 0) or (demandScore >= 32) or hot or targetMatched or userSugBuy
	local totals = (learningDb and learningDb.totals) or {}
	local ucbExplore = 1.0 + math.min(0.25, 0.12 * math.sqrt(math.log(math.max(2, (totals.wins or 0) + (totals.losses or 0)) + 2) / math.max(1, totalTrades)))
	local cushion = math.max(pol.undercutCushion, (speedMode == "MINUTES") and 0.006 or math.min(0.12, sigma * 0.90))
	local bpBoost = (buyPressurePct >= 60) and 1.15 or ((buyPressurePct <= 35) and 0.85 or 1.0)
	local predBoost = (pred1m.predPct >= 1.5 and 1.12) or (pred1m.predPct <= -2.0 and 0.82) or 1.0
	local catBoost = (ctx.catMomentum and ctx.catMomentum[category]) or 1.0
	local hrBoost = pol.hourBoost or 1.0
	local timeScale = (pol.preset and pol.preset.timeScale) or 1.0
	local bestCand: any = nil

	-- Strategy 1: Instant Cross-Book Arbitrage (0-second exit into live Bid!)
	if ask > 0 and bid > ask and listed > 0 then
		local qty = pickBundleQty(ask, true, maxSlotCapFrac)
		local net, fee, tax = ctx.calcNetProfit(ask, bid, qty, info, ex)
		local roi = net / math.max(1, ask * qty) * 100
		if net > 0 and roi >= math.min(1.0, effMinRoi) then
			bestCand = table.clone(marketRow)
			bestCand.qty = qty; bestCand.action = "ARB"; bestCand.actionLabel = "INSTANT WIN"; bestCand.strategyTag = "REACTIVE"
			bestCand.buyPrice = ask; bestCand.sellPrice = bid; bestCand.netProfit = net; bestCand.fee = fee; bestCand.tax = tax
			bestCand.roiPct = roi; bestCand.pFill = 0.98; bestCand.estCycleSec = 45
			bestCand.insurance = { score = 98, insured = true, reason = "Instant Bid > Ask" }
			bestCand.scorePerHr = (net * 0.98 * sugBoost) / 0.025
			bestCand.maxAllowedSpend = math.max(1000, math.floor((ctx.usableBudget or 0) * maxSlotCapFrac)); bestCand.isSlow = false
		end
	end

	-- Strategy 2: Exact-Price Live Ask Snipe (Supports 1%+ Insured Minutes Flips!)
	local snipeCeiling = math.max(math.floor(anchorFair * pol.snipeMaxRatio), math.floor(ind.bbLo * 1.02))
	if speedMode == "MINUTES" and bid > 0 then
		snipeCeiling = math.max(snipeCeiling, math.floor(ask))
	end
	if not blockSnipe and hasDemandProof and ask > 0 and listed > 0 and (targetMatched or userSugBuy or ask <= snipeCeiling or ind.bottomReversal or ind.squeeze or xGradeTag ~= nil) then
		local sellTarget = pol.exactOnly and math.floor(anchorFair) or Algo.AvoidRoundWall(math.floor(reservationPrice * (ind.squeeze and math.max(pol.sellMult, 1.04) or pol.sellMult) * (1 + (perf.sellBias or 0))), false)
		if bid > 0 then
			local bNet = ctx.calcNetProfit(ask, bid, 1, info, ex)
			if bNet > 0 and (bNet / ask * 100) >= effMinRoi then sellTarget = bid end
		end
		if speedMode == "MINUTES" and sellTarget <= ask and mkt > ask then
			sellTarget = math.max(sellTarget, math.floor(mkt * 0.99))
		end

		local unitNet = ctx.calcNetProfit(ask, sellTarget, 1, info, ex)
		local kFrac = computeKellyFraction(itemWR, unitNet, math.max(1, math.floor(ask * math.max(0.04, sigma))), maxSlotCapFrac)
		if (perf.consecLoss or 0) == 1 then kFrac *= 0.5 end

		local qty = pickBundleQty(ask, true, kFrac)
		local net, fee, tax = ctx.calcNetProfit(ask, sellTarget, qty, info, ex)
		local cushionNet = ctx.calcNetProfit(ask, math.floor(sellTarget * (1 - cushion)), qty, info, ex)
		local roi = (net / math.max(1, ask * qty)) * 100
		local feeMult = (fee > 0) and (net / fee) or 10
		local ins = Algo.ComputeTradeInsurance(st, ind, ask, sellTarget, net, fee, confidence, pol.speedCfg)

		local cushionPass = (speedMode == "MINUTES") and (net > 0 and ins.insured) or (cushionNet >= 0)
		local feePass = (unitFee < 5000) or (feeMult >= ((speedMode == "MINUTES") and 1.25 or 1.5))

		if ((net > 0 and roi >= effMinRoi and cushionPass) or (targetMatched and net > 0)) and feePass then
			local pSell, estSellSec = ctx.estimateSellTime(st, perf, sellTarget, anchorFair, hot, timeScale)
			-- Speed horizon filter (soft penalty or filter so MINUTES sticks to fast turnover!)
			local horizonOk = true
			if speedMode == "MINUTES" and not ins.insured then horizonOk = false end
			if speedMode == "HOURLY" and roi < 7.5 and not userSugBuy then horizonOk = false end

			local ev = (net * pSell) - ((1 - pSell) * ask * qty * ((speedMode == "MINUTES") and 0.02 or 0.04))
			if horizonOk and ev > 0 then
				local mult = (ind.squeeze and 1.25 or 1.0) * (xGradeTag and 1.18 or 1.0) * (targetMatched and 1.40 or 1.0) * sugBoost * predBoost * (ins.insured and 1.15 or 1.0)
				local score = (ev / math.max(estSellSec / 3600, 0.04)) * mult * ucbExplore * bpBoost * catBoost * hrBoost
				if not bestCand or score > bestCand.scorePerHr then
					bestCand = table.clone(marketRow)
					bestCand.qty = qty; bestCand.action = "SNIPE"; bestCand.insurance = ins
					bestCand.strategyTag = (speedMode == "MINUTES" and "MIN-1%") or xGradeTag or (ind.bottomReversal and "SNIPER" or (ind.atrPct <= 9.5 and demandScore >= 45 and "STEADY" or "REACTIVE"))
					bestCand.actionLabel = targetMatched and "TARGET SNIPE" or (userSugBuy and "SUGGESTED BUY" or (ind.squeeze and "SQUEEZE BUY" or (speedMode == "MINUTES" and "MIN INSURED BUY" or "EXACT ASK BUY")))
					bestCand.buyPrice = ask; bestCand.sellPrice = sellTarget; bestCand.netProfit = net; bestCand.fee = fee; bestCand.tax = tax
					bestCand.roiPct = roi; bestCand.pFill = pSell; bestCand.estCycleSec = estSellSec; bestCand.scorePerHr = score
					bestCand.maxAllowedSpend = math.max(1000, math.floor((ctx.usableBudget or 0) * kFrac)); bestCand.isSlow = (estSellSec >= 2400)
				end
			end
		end
	end

	-- Strategy 3: Self-Tuned Spread Bid
	if not pol.exactOnly and os.time() >= (perf.bidCooldownUntil or 0) and hasDemandProof and (not pol.requireMarket or mkt > 0 or hot or userSugBuy) then
		local exitRef = (ask > 1 and listed >= 25) and (ask - 1) or reservationPrice
		local exitSell = Algo.AvoidRoundWall((ask > 1) and math.min(ask - 1, math.floor(exitRef * pol.sellMult * (1 + (perf.sellBias or 0)))) or math.floor(exitRef * pol.sellMult), false)
		local halfSpread = math.max(1 - adjBidDisc, sigma * 1.10)
		if speedMode == "MINUTES" then halfSpread = math.min(halfSpread, 0.14) end
		if ind.er < 0.35 then halfSpread = math.max(0.10, halfSpread - 0.02) end
		if blockSnipe then halfSpread = math.max(halfSpread, 0.26) end

		local estBid = Algo.AvoidRoundWall(math.floor(exitSell * (1 - halfSpread)), true)
		if bid > 0 then estBid = math.max(estBid, bid + math.max(1, math.floor((exitSell - bid) * 0.02))) end
		if ask > 1 then estBid = math.min(estBid, ask - 1) end

		local unitNet = ctx.calcNetProfit(math.max(1, estBid), exitSell, 1, info, ex)
		local kFrac = computeKellyFraction(itemWR, unitNet, math.max(1, math.floor(math.max(1, estBid) * math.max(0.05, sigma))), maxSlotCapFrac)
		if (perf.consecLoss or 0) == 1 then kFrac *= 0.5 end

		local qty = pickBundleQty(math.max(1, estBid), false, kFrac)
		local maxSafeBid = math.floor(((exitSell * qty * (1 - ctx.getTaxRate(ex)) - ctx.getSellFee(info, qty, ex)) / (1 + effMinRoi / 100)) / qty)
		local targetBid = math.min(estBid, maxSafeBid)

		if targetBid >= 1 and exitSell > targetBid then
			local net, fee, tax = ctx.calcNetProfit(targetBid, exitSell, qty, info, ex)
			local cushionNet = ctx.calcNetProfit(targetBid, math.floor(exitSell * (1 - cushion)), qty, info, ex)
			local roi = (net / math.max(1, targetBid * qty)) * 100
			local ins = Algo.ComputeTradeInsurance(st, ind, targetBid, exitSell, net, fee, confidence, pol.speedCfg)
			local cushionOk = (speedMode == "MINUTES") and (net > 0 and ins.insured) or (cushionNet >= 0)
			if net > 0 and roi >= effMinRoi and cushionOk and (unitFee < 5000 or (net / math.max(1, fee)) >= 1.35) then
				local pBid, estBidSec = ctx.estimateBidAccept(st, perf, targetBid, anchorFair, hot)
				local pSell, estSellSec = ctx.estimateSellTime(st, perf, exitSell, anchorFair, hot, timeScale)
				local totalSec = estBidSec + estSellSec
				local ev = (net * pBid * pSell) - ((1 - pSell) * targetBid * qty * 0.03)
				local speedFit = (speedMode ~= "MINUTES") or (totalSec <= 420 or ins.insured)
				if ev > 0 and speedFit then
					local sTag = (speedMode == "MINUTES" and "MIN-BID") or ((ind.atrPct <= 9.5 and demandScore >= 45 and (targetBid * qty) <= (ctx.usableBudget or 0) * 0.26) and "STEADY" or "PROFIT")
					local score = (ev / math.max(totalSec / 3600, 0.06)) * ((bid > 0 and (bid / targetBid) >= 0.90) and 1.18 or 1.0) * (((perf.bidFills or 0) >= 2) and 1.15 or 1.0) * sugBoost * predBoost * ucbExplore * bpBoost * catBoost * hrBoost
					if not bestCand or score > bestCand.scorePerHr then
						bestCand = table.clone(marketRow)
						bestCand.qty = qty; bestCand.action = "BID"; bestCand.insurance = ins; bestCand.strategyTag = sTag
						bestCand.actionLabel = userSugBuy and "SUGGESTED BID" or ((sTag == "STEADY") and "STEADY BID" or (sTag == "MIN-BID" and "MIN INSURED BID" or "PROFIT BID"))
						bestCand.buyPrice = targetBid; bestCand.sellPrice = exitSell; bestCand.netProfit = net; bestCand.fee = fee; bestCand.tax = tax
						bestCand.roiPct = roi; bestCand.pFill = pBid * pSell; bestCand.estCycleSec = totalSec; bestCand.scorePerHr = score
						bestCand.maxAllowedSpend = math.max(1000, math.floor((ctx.usableBudget or 0) * kFrac)); bestCand.isSlow = (totalSec >= 2700)
					end
				end
			end
		end
	end

	if not bestCand then marketRow.blockReason = string.format("no price clears tax, fee and the %.1f%% profit floor", effMinRoi) end
	return marketRow, bestCand
end

function Algo.PickNextCandidate(rankedOpps: { any }, activeByKey: { [string]: boolean }, slowCount: number, slotCap: number, slotsUsed: number, freeSlots: number, usableBudget: number, pol: any, activeSellFloorByKey: { [string]: number }?): any?
	for _, cand in ipairs(rankedOpps or {}) do
		local totalCost = cand.buyPrice * (cand.qty or 1)
		local canStack = pol.allowDualSide and (cand.hot or pol.turbo) and (slotsUsed < slotCap - 1)
		if (not activeByKey[cand.key] or canStack) and totalCost <= cand.maxAllowedSpend and totalCost <= usableBudget then
			local ownSellFloor = activeSellFloorByKey and activeSellFloorByKey[cand.key]
			local washBlocked = ownSellFloor and cand.buyPrice >= (pol.turbo and ownSellFloor or math.floor(ownSellFloor * 0.85))
			if not washBlocked and (cand.action ~= "BID" or freeSlots > pol.reserveSlot) then
				local slowBlocked = cand.isSlow and ((slotCap <= 4 and slowCount >= 1) or (pol.overdrive and freeSlots == 1 and slowCount >= 1) or (pol.speedMode == "MINUTES"))
				if not slowBlocked then return cand end
			end
		end
	end
	return nil
end

function Algo.PickProbeCandidate(allRows: { any }, activeByKey: { [string]: boolean }, activeSellFloorByKey: { [string]: number }?, usableBudget: number, ex: any?, pol: any, memCfg: any, ctx: any): any?
	if pol.turbo or usableBudget < 5000 or not pol.tradingAllowed or (pol.speedCfg and pol.speedCfg.allowProbes == false) then return nil end
	local nowT, bestProbe, bestScore = os.time(), nil, -1
	local buckets = { 0.85, 0.80, 0.75, 0.70 }

	for _, r in ipairs(allRows or {}) do
		if not activeByKey[r.key] and not r.stale and not r.isTrap and (r.listed or 0) >= 2 and (r.demandScore or 0) >= 22 and (r.confidence or 0) >= 40 and (r.fairRef or 0) >= 5000 then
			if (not memCfg.rarityAllowBuy or memCfg.rarityAllowBuy[r.rarity] ~= false) and (not memCfg.categoryAllow or memCfg.categoryAllow[r.category] ~= false) then
				local info = ctx.parseKey(r.key)
				local perf = ctx.getPerf(r.key)
				local remLim = info and ctx.getRemainingGroupLimit(info, ex) or 0
				if info and remLim >= 1 and nowT >= (perf.cooldownUntil or 0) and (pol.allowHighFee or (info.FeeClass ~= "unit" and info.FeeClass ~= "divine")) then
					local exitSell = (r.ask > 1) and math.min(r.ask - 1, math.floor(r.fairRef * 0.96)) or math.floor(r.fairRef * 0.95)
					if exitSell > 0 then
						local pbMap = type(perf.probeBuckets) == "table" and perf.probeBuckets or {}
						for _, ratio in ipairs(buckets) do
							local bKey = tostring(math.floor(ratio * 100))
							local bStat = pbMap[bKey]
							if not bStat or (nowT - (bStat.lastAt or 0)) >= 900 then
								local pBid = Algo.AvoidRoundWall(math.floor(r.fairRef * ratio), true)
								if r.ask > 1 then pBid = math.min(pBid, r.ask - 1) end
								if r.bid > 0 then pBid = math.max(pBid, r.bid + 1) end
								local ownSell = activeSellFloorByKey and activeSellFloorByKey[r.key]
								if pBid >= 4000 and pBid <= math.floor(usableBudget * 0.25) and (not ownSell or pBid < ownSell * 0.85) then
									local net, fee, tax = ctx.calcNetProfit(pBid, exitSell, 1, info, ex)
									local roi = (net / pBid) * 100
									if net >= 500 and roi >= math.max(6, pol.minRoiPct) then
										local uncBonus = (bStat and bStat.n > 0) and (1 + 0.5 / bStat.n) or 1.8
										local score = (net * (r.demandScore / 100 + 0.2)) * uncBonus
										if score > bestScore then
											bestScore = score
											bestProbe = table.clone(r)
											bestProbe.qty = 1; bestProbe.action = "BID"; bestProbe.isProbe = true; bestProbe.probeBucket = bKey
											bestProbe.strategyTag = "PROBE"; bestProbe.actionLabel = "PROBE " .. bKey .. "%"
											bestProbe.buyPrice = pBid; bestProbe.sellPrice = exitSell
											bestProbe.netProfit = net; bestProbe.fee = fee; bestProbe.tax = tax; bestProbe.roiPct = roi
											bestProbe.estCycleSec = 600; bestProbe.scorePerHr = score; bestProbe.isSlow = false
											bestProbe.maxAllowedSpend = math.floor(usableBudget * 0.25)
										end
									end
								end
							end
						end
					end
				end
			end
		end
	end
	return bestProbe
end

-- ============================================================================
-- 9. Live Condition Evaluator (Speed-Horizon Aware Exits & Trailing)
-- ============================================================================
function Algo.EvaluateActivePosition(off: any, pos: any, st: any?, ex: any?, pol: any, topOpp: any?, slotsFull: boolean, nowMsec: number, ctx: any): (string?, number?, string?)
	if not off or (off.Status ~= "open" and off.Status ~= "pending") then return nil, nil, nil end
	local info = ctx.parseKey(off.ItemKey); if not info then return nil, nil, nil end

	local createdMs = (pos and pos.createdAtMs) or off.CreatedAtMs or nowMsec
	local inTradeSec = math.max(0, (nowMsec - createdMs) / 1000)
	local ask, bid, mkt, listed = st and (tonumber(st.ask) or 0) or 0, st and (tonumber(st.bid) or 0) or 0, st and (tonumber(st.market) or 0) or 0, st and (tonumber(st.listed) or 0) or 0
	local dScore, fairRef = st and (tonumber(st.demandScore) or 35) or 35, (mkt > 0 and mkt) or (ask > 0 and ask) or (pos and pos.targetSell) or off.Price
	local sCfg = pol.speedCfg or Algo.SPEED_CONFIG.ADAPTIVE
	local isMinutes = (pol.speedMode == "MINUTES")

	local turbo = pol.turbo or (pos and pos.turbo and Algo.TURBO.REACTIVE_FAST)
	if turbo and off.Status == "open" then
		local activeSec = (nowMsec - ((pos and pos.activeAtMs) or off.ActiveAtMs or createdMs)) / 1000
		if off.Side == "buy" then
			if (off.Filled or 0) < (off.Qty or 1) and (off.ItemsBox or 0) == 0 and activeSec >= turbo.buyWait then
				return "CANCEL_BUY", nil, "Not filled in " .. turbo.buyWait .. "s"
			end
			return nil, nil, nil
		end
		if pos and (pos.buyPrice or 0) > 0 and not pos.isInvSell then
			if activeSec < turbo.sellWait then return nil, nil, nil end
			local qty = math.max(1, (off.Qty or 1) - (off.Filled or 0))
			if pos.reserve then
				-- the rise has passed: take it back to the bag instead of chasing it down
				if activeSec >= turbo.sellWait * 6 and ask > 0 and ask < off.Price * 0.95 then
					return "PULL_SELL", nil, "Reserve rise faded"
				end
				return nil, nil, nil
			end
			local price = Algo.TurboSellPrice(pos.buyPrice, qty, info, st, ex, ctx, turbo.minRoi, pos.feePaid)
			if not price then
				if slotsFull and activeSec >= turbo.sellWait * 10 then return "PULL_SELL", nil, "Price fell: holding in bag" end
				return nil, nil, nil
			end
			-- every relist costs a fee, so only move for a real reason
			local intoBid = bid >= price and price < off.Price
			local undercut = ask > 0 and ask < off.Price and price < off.Price * 0.995
			local rise = ask > off.Price * 1.10 and price > off.Price * 1.05
			if intoBid or undercut or rise then return "REPRICE_SELL", price, "Turbo reprice -> " .. tostring(price) end
			return nil, nil, nil
		end
	end

	if off.Side == "buy" and (off.Filled or 0) < (off.Qty or 1) and (off.ItemsBox or 0) == 0 and off.Status == "open" then
		if pos and pos.isProbe then
			if slotsFull and topOpp and topOpp.key ~= off.ItemKey then return "OPP_GRAB_CANCEL", nil, "Pre-empting Probe for " .. topOpp.name end
			if inTradeSec >= 110 then return "CANCEL_BUY", nil, "Probe TTL completed" end
		end
		if st and (st.samples or 0) >= 2 then
			local ind = Algo.ComputeIndicators(st, math.max(1, fairRef))
			local thought, _, _, bearish = Algo.ClassifyThought(st, ind, fairRef, Algo.IsHot(off.ItemKey, info), true, false)
			if bearish or (pol.avoidEmptyAndFlooded and (listed == 0 or thought == "OVERSUPPLIED")) then return "CANCEL_BUY", nil, "Market turned " .. thought end
			if bid > off.Price and inTradeSec >= (sCfg.bidOutbidSec or 30) and ctx.calcNetProfit(bid + 1, (pos and pos.targetSell) or fairRef, 1, info, ex) <= 0 then
				return "CANCEL_BUY", nil, "Outbid above profitable price"
			end
		end
		if slotsFull and topOpp and pol.allowOppGrab ~= false and inTradeSec >= 20 then
			local curScore = (pos and pos.predNet and pos.predSellSec) and (pos.predNet / math.max(pos.predSellSec / 3600, 0.1)) or 0
			if topOpp.key ~= off.ItemKey and topOpp.scorePerHr >= math.max(10000, curScore * 1.45) then return "OPP_GRAB_CANCEL", nil, "Opportunity Grab -> " .. topOpp.name end
		end
		if inTradeSec >= (pol.bidTtlSec or 210) then return "CANCEL_BUY", nil, "Buy offer timed out" end
		return nil, nil, nil
	end

	if off.Side == "sell" and off.Status == "open" and pos and pos.buyPrice ~= nil then
		local activeMs = pos.activeAtMs or off.ActiveAtMs or createdMs; if nowMsec < activeMs then return nil, nil, nil end
		local activeSec, qty = (nowMsec - activeMs) / 1000, math.max(1, (off.Qty or 1) - (off.Filled or 0))
		local sellFee = ctx.getSellFee(info, qty, ex)
		local minRepricePct = isMinutes and 0.008 or 0.03
		local minRepriceNet = math.max(250, math.floor(pos.buyPrice * qty * minRepricePct))

		if not pos.isInvSell and ask > math.floor(off.Price * 1.12) and mkt > math.floor(off.Price * 1.10) and activeSec >= (sCfg.trailWaitSec or 60) then
			local trailPx = Algo.AvoidRoundWall(math.min(ask - 1, math.floor(mkt * 0.98)), false)
			local extraGain = ctx.calcNetProfit(pos.buyPrice, trailPx, qty, info, ex) - ctx.calcNetProfit(pos.buyPrice, off.Price, qty, info, ex)
			if extraGain >= (sellFee * 3.5) then
				return "REPRICE_SELL", trailPx, "Trailing UP (+3.5x Fee gain) -> " .. tostring(trailPx)
			end
		end

		if bid > 0 and bid < off.Price then
			local bidNet = ctx.calcNetProfit(pos.buyPrice, bid, qty, info, ex)
			local roiBid = (pos.buyPrice > 0) and (bidNet / (pos.buyPrice * qty) * 100) or 100
			local reqBidRoi = isMinutes and 0.8 or math.max(3.5, (pol.minRoiPct or 6) * 0.65)
			if pos.isInvSell or (bidNet >= minRepriceNet and roiBid >= reqBidRoi) then
				return "REPRICE_SELL", bid, "Taking profitable Buyer Bid @ " .. tostring(bid)
			end
		end

		local repriceStage = pos.repriceStage or 0
		if ask > 0 and ask < off.Price and activeSec >= (sCfg.askMatchSec or 25) then
			if not (repriceStage >= 2 and activeSec < 180 and ((off.Price - ask) / math.max(1, off.Price)) < 0.03) then
				local ind = st and Algo.ComputeIndicators(st, math.max(1, fairRef)) or nil
				if isMinutes or (ind and ind.supplyRising) or dScore < 48 or activeSec >= 300 then
					local stepPrice = pol.exactOnly and ask or (ask - 1)
					if (pos.isInvSell or ctx.calcNetProfit(pos.buyPrice, stepPrice, qty, info, ex) >= minRepriceNet) and stepPrice < off.Price and stepPrice >= 1 then
						return "REPRICE_SELL", stepPrice, "Live undercut match -> " .. tostring(stepPrice)
					elseif activeSec >= (isMinutes and 150 or (pol.tLiqMin or 25) * 40) then
						local be = math.ceil(((pos.buyPrice * qty) + sellFee) / (qty * (1 - ctx.getTaxRate(ex))))
						if be < off.Price and be >= 1 then return "REPRICE_SELL", be, "Break-Even exit -> " .. tostring(be) end
					end
				end
			end
		end

		if slotsFull and not pos.isInvSell and topOpp and pol.allowOppGrab ~= false and activeSec >= (isMinutes and 120 or 260) and topOpp.key ~= off.ItemKey and bid > 0 then
			local curEstRate = (pos.predNet and pos.predSellSec) and (pos.predNet / math.max(pos.predSellSec / 3600, 0.25)) or 0
			if topOpp.scorePerHr >= math.max(20000, curEstRate * 1.85) and bid >= math.floor(pos.buyPrice * (1 - (pol.maxStopLossPct or 6) / 100)) and bid < off.Price then
				return "REPRICE_SELL", bid, "Opp Grab Exit -> " .. topOpp.name
			end
		end
	end

	return nil, nil, nil
end

function Algo.EvaluateOpportunity(tag: string, st: any, ex: any?, pol: any, memCfg: any, learningDb: any, ctx: any): any?
	local _, cand = Algo.AnalyzeMarketCell(tag, st, ex, pol, memCfg, learningDb, ctx)
	return cand
end


function Algo.RecordAndEvaluatePredictions(marketStats: { [string]: any }, allRows: { any }, learningDb: any, nowSec: number): number
	if type(learningDb) ~= "table" then return 0 end
	local evalCount = Algo.EvaluateDuePredictions(marketStats, learningDb, nowSec)
	if type(learningDb.pendingPreds) ~= "table" then learningDb.pendingPreds = {} end
	if type(learningDb.predLastQueued) ~= "table" then learningDb.predLastQueued = {} end
	if type(learningDb.patternLastLogged) ~= "table" then learningDb.patternLastLogged = {} end

	-- Build pending index to avoid duplicate queues
	local activeKeys = {}
	for _, pp in ipairs(learningDb.pendingPreds) do
		activeKeys[tostring(pp.tag) .. "|" .. tostring(pp.horizon)] = true
	end

	-- Pick top active / liquid movers (up to 12) for 30s / 1m / 1h prediction tracking
	local movers = {}
	for _, r in ipairs(allRows or {}) do
		if r and not r.stale and (r.demandScore or 0) >= 18 and ((r.ask or 0) > 0 or (r.market or 0) > 0) then
			movers[#movers + 1] = r
		end
	end
	table.sort(movers, function(a, b)
		if (a.churnPerHr or 0) ~= (b.churnPerHr or 0) then return (a.churnPerHr or 0) > (b.churnPerHr or 0) end
		return (a.demandScore or 0) > (b.demandScore or 0)
	end)

	local maxQueue = math.min(#movers, 12)
	for i = 1, maxQueue do
		local r = movers[i]
		local st = marketStats[r.tag]
		if st and (st.samples or 0) >= 2 and r.ind then
			for hKey, hSec in pairs(Algo.PRED_HORIZONS) do
				if #learningDb.pendingPreds < 90 then
					local lk = r.tag .. "|" .. hKey
					local lastQ = learningDb.predLastQueued[lk] or 0
					if not activeKeys[lk] and (nowSec - lastQ) >= math.max(20, math.floor(hSec * 0.5)) then
						local pred = Algo.ComputeMarketPrediction(st, r.ind, learningDb, hKey)
						if pred.refPrice > 0 then
							learningDb.pendingPreds[#learningDb.pendingPreds + 1] = {
								tag = r.tag, key = r.key, name = r.name, horizon = hKey,
								dueAt = nowSec + hSec, basePx = pred.refPrice, predPct = pred.predPct, pattern = pred.pattern,
							}
							learningDb.predLastQueued[lk] = nowSec
							activeKeys[lk] = true
						end
					end
				end
			end

			-- Log notable live market patterns (throttled per key+pattern every 180s)
			local patTag = (r.ind.squeeze and "SQUEEZE_UP") or (r.ind.bottomReversal and "MEAN_REV_UP") or (r.ind.isDropping and "SUPPLY_DUMP") or nil
			if patTag then
				local pKey = r.key .. "|" .. patTag
				if (nowSec - (learningDb.patternLastLogged[pKey] or 0)) >= 180 then
					learningDb.patternLastLogged[pKey] = nowSec
					local msg = string.format("%s [%s] @ Ask:%s", r.name:sub(1, 18), patTag, tostring(r.ask))
					local reason = (patTag == "SQUEEZE_UP" and "Listed dropped >=35% while Ask climbed")
						or (patTag == "MEAN_REV_UP" and string.format("Z=%.1f oversold with RSI hook up", r.ind.zScore or 0))
						or "Repeated seller undercuts + rising supply"
					Algo.PushPatternInsight(learningDb, "PATTERN", msg, reason, patTag == "SUPPLY_DUMP" and "WARN" or "GOOD")
				end
			end
		end
	end
	return evalCount
end

function Algo.EvaluateUserSuggestions(userSuggestions: { any }, allRows: { any }, rankedOpps: { any }, pol: any, learningDb: any, activeByKey: { [string]: boolean }, ownedByKey: { [string]: boolean }): { any }
	if type(learningDb) ~= "table" then return {} end
	local rowByKey, oppByKey = {}, {}
	for _, r in ipairs(allRows or {}) do
		if not rowByKey[r.key] or (r.scorePerHr or 0) > (rowByKey[r.key].scorePerHr or 0) then rowByKey[r.key] = r end
	end
	for _, o in ipairs(rankedOpps or {}) do
		if not oppByKey[o.key] or (o.scorePerHr or 0) > (oppByKey[o.key].scorePerHr or 0) then oppByKey[o.key] = o end
	end

	local thoughts = {}
	for _, sg in ipairs(userSuggestions or {}) do
		if sg and sg.active ~= false then
			local row = rowByKey[sg.key]
			local opp = oppByKey[sg.key]
			local verdict, reason, colTag = "ANALYZING", "Waiting for fresh market scan...", "INFO"

			if sg.action == "FOCUS" then
				verdict = "FOCUSED (+25%)"
				reason = row and string.format("Live Ask:%s Dem:%d Conf:%d | Express watch ON", tostring(row.ask or 0), row.demandScore or 0, row.confidence or 0) or "Added to Express Priority Queue"
				colTag = "GOOD"
			elseif sg.action == "TARGET" then
				local tp = tonumber(sg.targetPrice) or 0
				local ask = row and (row.ask or 0) or 0
				if ask > 0 and tp > 0 and ask <= tp then
					verdict = "TARGET HIT!"; reason = string.format("Live Ask %d <= Target %d -> Eligible to Snipe", ask, tp); colTag = "GOOD"
				else
					verdict = "WATCHING TARGET"; reason = string.format("Current Ask %d vs Target %d", ask, tp); colTag = "INFO"
				end
			elseif sg.action == "SELL" then
				if ownedByKey and ownedByKey[sg.key] then
					verdict = "SELL QUEUED"; reason = row and string.format("Owned in bag -> Best Bid:%d / Ask:%d", row.bid or 0, row.ask or 0) or "Owned -> queued for sale"; colTag = "GOOD"
				elseif activeByKey and activeByKey[sg.key] then
					verdict = "ACTIVE ORDER"; reason = "Already listed/active on exchange"; colTag = "INFO"
				else
					verdict = "NOT HELD"; reason = "No unequipped copy currently in bag to sell"; colTag = "WARN"
				end
			elseif sg.action == "BUY" then
				if not pol.tradingAllowed then
					verdict = "PAUSED (NONE)"; reason = "Speed Mode is NONE (scan-only)"; colTag = "WARN"
				elseif activeByKey and activeByKey[sg.key] then
					verdict = "ACTIVE IN SLOT"; reason = "Already holding active position on this item"; colTag = "INFO"
				elseif opp then
					local insScore = (opp.insurance and opp.insurance.score) or 0
					verdict = "APPROVED (+45%)"
					reason = string.format("%s @ %d -> Sell %d (+%.1f%% ROI | Ins:%d)", opp.actionLabel or "BUY", opp.buyPrice or 0, opp.sellPrice or 0, opp.roiPct or 0, insScore)
					colTag = "GOOD"
				elseif row then
					if row.isTrap or row.thought == "PRICE DROPPING" or row.thought == "OVERSUPPLIED" then
						verdict = "REJECTED (SAFETY)"; reason = "Blocked: " .. tostring(row.thoughtDesc or row.thought); colTag = "BAD"
					elseif row.insurance and not row.insurance.insured then
						verdict = "INSURANCE HOLD"; reason = "Waiting safer entry: " .. tostring(row.insurance.reason); colTag = "WARN"
					elseif (row.netProfit or 0) <= 0 then
						verdict = "WAITING DIP"; reason = string.format("Current Ask %d unprofitable after 10%% tax+fee", row.ask or 0); colTag = "WARN"
					else
						verdict = "CONFIDENCE WAIT"; reason = string.format("Conf %d < Min %d (gathering more scans)", row.confidence or 0, pol.minConfidence or 56); colTag = "INFO"
					end
				end
			end

			thoughts[#thoughts + 1] = {
				id = sg.id, key = sg.key, name = sg.name or sg.key, action = sg.action,
				verdict = verdict, reason = reason, colTag = colTag, ts = sg.ts or os.time(),
			}
		end
	end
	learningDb.suggestionThoughts = thoughts
	return thoughts
end

return Algo
