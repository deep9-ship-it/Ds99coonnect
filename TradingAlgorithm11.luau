--!optimize 2
-- ============================================================================
-- TradingAlgorithm.luau  [v11.0.0 — Script 1 of 2]
-- Complete v11 Upgrade:
--   • 2-Stage Confidence Engine (Algo.ComputeEntryConfidence 0..100)
--   • Idle-Slot Profitable Price Discovery (Algo.PickProbeCandidate — 0-Fee Bids)
--   • Anti-Manipulation & Illiquid Trap Shield (3-Check Fake-Market Filter)
--   • GroupLimits 80% Quota Protector + Compounding Budget ("Snowball Curve")
--   • Fee-Risk Filter (ExpectedNet / SellFee) + Upward Trailing Profit Lock
--   • Wash/Self-Competition Guard + Sell-Speed Regret Bias (perf.sellBias)
--   • Offline Market Drift Report (Algo.ComputeOfflineDrift)
--   • Preserves OVERDRIVE, REACTIVE_FAST, STEADY_FAST, X-GRADE & MANUAL_DOCS
-- ============================================================================

local Algo = {}
Algo.VERSION = "11.0.0-TradingAlgorithm"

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
		{ name = "OVERDRIVE",     desc = "Fuses ALL engines (REACTIVE + STEADY + SNIPER + PROFIT + X-GRADE) + Idle Price Probing." },
		{ name = "AUTO",          desc = "Adapts automatically between SAFE, REACTIVE_FAST, OVERDRIVE & PROFIT based on heat & bankroll." },
		{ name = "REACTIVE_FAST", desc = "Exact-price taker: buys live profitable Asks at exact price & exits at profitable Bid or refreshed Ask." },
		{ name = "STEADY_FAST",   desc = "Targets affordable (<=26% budget) high-demand steady movers for smooth 3-slot compounding." },
		{ name = "PROFIT",        desc = "Targets wider spread Buy Offers and high-grade gear/charms with bigger per-trade margins." },
		{ name = "SAFE",          desc = "Strict high-demand, high-Confidence (>=72) Market items with deep buyer protection." },
		{ name = "SCALPER",       desc = "Rapid small-spread bundle flips on liquid stacks and quick charms." },
		{ name = "SNIPER",        desc = "Hunts deep Z-Score / Bollinger dips, 5-star/+10 probes & Supply Squeezes only." },
	},
	THOUGHTS = {
		{ tag = "INSTANT WIN",      desc = "Top Buyer Bid > Cheapest Seller Ask after Fee+Tax -> zero-risk instant profit." },
		{ tag = "SUPPLY SQUEEZE",   desc = "Active listings dropped >=35% while Ask climbed -> strong upward momentum." },
		{ tag = "BOTTOM REVERSAL",  desc = "Oversold dip (Z <= -1.2) hooking upward on RSI -> high-probability bounce." },
		{ tag = "CHEAP DEAL",       desc = "Live Ask sits >=15% below verified TWAP/Market fair price." },
		{ tag = "HOT & STEADY",     desc = "High demand & low swing volatility -> prime fast-compounding target." },
		{ tag = "ILLIQUID TRAP",    desc = "Fake/manipulated Market spike or 0-Bid thin trap -> blocked automatically." },
		{ tag = "PRICE DROPPING",   desc = "Sellers actively undercutting downward -> bot waits for floor (blocked)." },
		{ tag = "OVERSUPPLIED",     desc = "Too many listings vs sales velocity -> slow/dead slot trap (blocked)." },
	},
	RULES = {
		"• 2-STAGE CONFIDENCE GATE: Bot analyzes the whole pool first (1 sweep + 25s) and blocks low-Confidence items.",
		"• IDLE PRICE PROBING: On empty slots, tests 0-fee profitable Buy buckets (72%-86% Fair) to discover hidden seller floors.",
		"• FULL AUDIT & REGRET: Saves every placement/cancel/fill; 5m post-mortems adjust BidBias & SellBias automatically.",
		"• QUOTA & FEE SAFETY: Reserves final 20% GroupLimits for >=15% ROI; high-fee Secrets/Divines require Conf >= 72.",
		"• UPWARD TRAILING & SNOWBALL: Trails sells upward if gain >= 4x Fee; Compound mode grows budget with session profits.",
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
		bidDisc = 0.82, sellMult = 0.98, snipeMaxRatio = 0.87, undercutCushion = 0.05,
		minRoiPct = 7, minConfidence = 56, tLiqMin = 26, maxStopLossPct = 6, bidTtlSec = 210,
		maxListed = 200000, reserveSlot = 0, requireMarket = false, allowDualSide = true,
		gammaRisk = 0.24, exactOnly = false, steadyOnly = false, overdrive = true, maxBudgetPct = 36,
	},
	SAFE = {
		bidDisc = 0.80, sellMult = 0.95, snipeMaxRatio = 0.82, undercutCushion = 0.08,
		minRoiPct = 14, minConfidence = 72, tLiqMin = 75, maxStopLossPct = 4, bidTtlSec = 660,
		maxListed = 350, reserveSlot = 1, requireMarket = true, allowDualSide = false,
		gammaRisk = 0.45, exactOnly = false, steadyOnly = false, overdrive = false, maxBudgetPct = 30,
	},
	REACTIVE_FAST = {
		bidDisc = 0.84, sellMult = 0.98, snipeMaxRatio = 0.87, undercutCushion = 0.04,
		minRoiPct = 7, minConfidence = 54, tLiqMin = 24, maxStopLossPct = 6, bidTtlSec = 180,
		maxListed = 200000, reserveSlot = 0, requireMarket = false, allowDualSide = true,
		gammaRisk = 0.20, exactOnly = true, steadyOnly = false, overdrive = false, maxBudgetPct = 40,
	},
	STEADY_FAST = {
		bidDisc = 0.82, sellMult = 0.96, snipeMaxRatio = 0.86, undercutCushion = 0.05,
		minRoiPct = 8, minConfidence = 60, tLiqMin = 28, maxStopLossPct = 5, bidTtlSec = 240,
		maxListed = 150000, reserveSlot = 0, requireMarket = false, allowDualSide = true,
		gammaRisk = 0.26, exactOnly = false, steadyOnly = true, overdrive = false, maxBudgetPct = 26,
	},
	PROFIT = {
		bidDisc = 0.77, sellMult = 1.02, snipeMaxRatio = 0.85, undercutCushion = 0.07,
		minRoiPct = 16, minConfidence = 62, tLiqMin = 60, maxStopLossPct = 6, bidTtlSec = 420,
		maxListed = 1800, reserveSlot = 1, requireMarket = false, allowDualSide = false,
		gammaRisk = 0.30, exactOnly = false, steadyOnly = false, overdrive = false, maxBudgetPct = 36,
	},
	SCALPER = {
		bidDisc = 0.85, sellMult = 0.95, snipeMaxRatio = 0.90, undercutCushion = 0.05,
		minRoiPct = 6, minConfidence = 54, tLiqMin = 18, maxStopLossPct = 7, bidTtlSec = 150,
		maxListed = 250000, reserveSlot = 0, requireMarket = false, allowDualSide = true,
		gammaRisk = 0.18, exactOnly = false, steadyOnly = false, overdrive = false, maxBudgetPct = 42,
	},
	SNIPER = {
		bidDisc = 0.74, sellMult = 0.98, snipeMaxRatio = 0.81, undercutCushion = 0.08,
		minRoiPct = 12, minConfidence = 62, tLiqMin = 30, maxStopLossPct = 6, bidTtlSec = 240,
		maxListed = 12000, reserveSlot = 1, requireMarket = false, allowDualSide = false,
		gammaRisk = 0.28, exactOnly = true, steadyOnly = false, overdrive = false, maxBudgetPct = 38,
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

function Algo.SelfModifyPresets(learningDb: any): { string }
	local changes = {}; if type(learningDb) ~= "table" then return changes end
	local ledger = type(learningDb.ledger) == "table" and learningDb.ledger or {}; if #ledger < 6 then return changes end
	if type(learningDb.presetDeltas) ~= "table" then learningDb.presetDeltas = {} end
	if type(learningDb.presetAuditLog) ~= "table" then learningDb.presetAuditLog = {} end

	local sumRatio, nRatio, byMode = 0, 0, {}
	for i = math.max(1, #ledger - 11), #ledger do
		local tr = ledger[i]; local m = tr.mode or "PROFIT"
		if not byMode[m] then byMode[m] = { w = 0, l = 0, reprice = 0 } end
		if (tr.net or 0) >= 0 then byMode[m].w += 1 else byMode[m].l += 1 end
		if tr.repriced then byMode[m].reprice += 1 end
		if (tr.predSellSec or 0) > 30 and (tr.holdSec or 0) > 10 then
			sumRatio += math.clamp(tr.holdSec / tr.predSellSec, 0.35, 3.0); nRatio += 1
		end
	end

	if nRatio >= 4 then
		local prevScale = tonumber(learningDb.timeCalibration) or 1.0
		local nextScale = math.clamp(prevScale * 0.70 + (sumRatio / nRatio) * 0.30, 0.55, 2.20)
		if math.abs(nextScale - prevScale) >= 0.03 then
			learningDb.timeCalibration = math.floor(nextScale * 100 + 0.5) / 100
			changes[#changes + 1] = string.format("Time model %.2fx -> %.2fx", prevScale, learningDb.timeCalibration)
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
				changes[#changes + 1] = string.format("%s WR %.0f%% -> raised cushion", mName, wr * 100)
			elseif wr >= 0.85 and rep <= 0.15 then
				d.bidDisc = math.clamp((d.bidDisc or 0) + 0.01, -0.08, 0.05)
				d.gammaRisk = math.clamp((d.gammaRisk or 0) - 0.03, -0.10, 0.25)
				changes[#changes + 1] = string.format("%s WR %.0f%% -> nudged Bid +1%%", mName, wr * 100)
			end
			if rep > 0.30 then
				d.sellMult = math.clamp((d.sellMult or 0) - 0.015, -0.06, 0.03)
				changes[#changes + 1] = string.format("%s reprice %.0f%% -> Sell -1.5%%", mName, rep * 100)
			end
		end
	end

	for _, c in ipairs(changes) do table.insert(learningDb.presetAuditLog, 1, { ts = os.time(), text = c }) end
	while #learningDb.presetAuditLog > 40 do table.remove(learningDb.presetAuditLog) end
	return changes
end

-- ============================================================================
-- 4. Two-Tier Timestamped Microstructure + Activity Summary
-- ============================================================================
function Algo.IngestTimestampedSample(st: any, info: any, g: number, l: number, data: any, nowSec: number, rarity: string, category: string): { any }
	local inferredTrades = {}
	if type(st.samplesList) ~= "table" then st.samplesList = {} end
	if type(st.hourlyBars) ~= "table" then st.hourlyBars = {} end
	if type(st.askHist) ~= "table" then st.askHist = {} end
	if type(st.mktHist) ~= "table" then st.mktHist = {} end
	if type(st.listedHist) ~= "table" then st.listedHist = {} end

	local ask, bid, mkt, rec, gui = tonumber(data.Ask) or 0, tonumber(data.Bid) or 0, tonumber(data.Market) or 0, tonumber(data.Recent) or 0, tonumber(data.Guide) or 0
	local listed, forSale = tonumber(data.Listed) or 0, tonumber(data.ForSale) or 0
	local prevListed, prevAsk, prevBid, prevRec = st.listed or 0, st.ask or 0, st.bid or 0, st.recent or 0
	local dtHr = (st.updatedAt and st.updatedAt > 0) and math.max((nowSec - st.updatedAt) / 3600, 1 / 3600) or 0.02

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

		local moved = (#inferredTrades > 0 and 1.2 or 0) + ((ask > 0 and prevAsk > 0 and ask ~= prevAsk) and 0.9 or 0) + ((bid ~= prevBid) and 0.6 or 0) + ((listed ~= prevListed) and 0.6 or 0)
		st.churnPerHr = (st.churnPerHr or 0) * 0.70 + math.min(240, moved / dtHr) * 0.30
		st.unitsBoughtPerHr = (st.unitsBoughtPerHr or 0) * 0.72 + math.min(3000, unitsBought / dtHr) * 0.28

		local bH, sD = 0, 0
		for _, tr in ipairs(inferredTrades) do
			if tr.side == "BUYER_HIT_ASK" or tr.side == "PRICE_BREAKOUT" then bH += 1 elseif tr.side == "SELLER_TO_BID" or tr.side == "SUPPLY_SURGE" then sD += 1 end
		end
		if bH + sD > 0 then st.buyPressurePct = (st.buyPressurePct or 50) * 0.75 + (bH / (bH + sD) * 100) * 0.25 end
	end

	st.samplesList[#st.samplesList + 1] = { t = nowSec, ask = ask, bid = bid, mkt = mkt, rec = rec, gui = gui, listed = listed, fs = forSale }
	while #st.samplesList > 36 do table.remove(st.samplesList, 1) end

	local barBucket = math.floor(nowSec / 1800) * 1800
	local lastBar = st.hourlyBars[#st.hourlyBars]
	local refPx = (mkt > 0 and mkt) or (rec > 0 and rec) or ask
	if refPx > 0 then
		if not lastBar or lastBar.t ~= barBucket then
			st.hourlyBars[#st.hourlyBars + 1] = { t = barBucket, avg = refPx, loAsk = (ask > 0 and ask or refPx), hiBid = (bid > 0 and bid or 0), n = 1 }
			while #st.hourlyBars > 24 do table.remove(st.hourlyBars, 1) end
		else
			lastBar.n += 1; lastBar.avg = math.floor(lastBar.avg + (refPx - lastBar.avg) / lastBar.n)
			if ask > 0 and ask < lastBar.loAsk then lastBar.loAsk = ask end
			if bid > lastBar.hiBid then lastBar.hiBid = bid end
		end
	end

	if mkt > 0 then
		st.mktHist[#st.mktHist + 1] = mkt; while #st.mktHist > 24 do table.remove(st.mktHist, 1) end
		if (st.emaMarket or 0) > 0 then st.volPct = (st.volPct or 0) * 0.75 + (math.abs(mkt - st.emaMarket) / st.emaMarket * 100) * 0.25; st.emaMarket = st.emaMarket * 0.70 + mkt * 0.30
		else st.emaMarket = mkt end
	end
	if ask > 0 then st.askHist[#st.askHist + 1] = ask; while #st.askHist > 24 do table.remove(st.askHist, 1) end; st.emaAsk = ((st.emaAsk or 0) > 0) and (st.emaAsk * 0.70 + ask * 0.30) or ask end
	st.listedHist[#st.listedHist + 1] = listed; while #st.listedHist > 24 do table.remove(st.listedHist, 1) end

	st.ask = ask; st.bid = bid; st.listed = listed; st.forSale = forSale
	st.market = mkt; st.recent = rec; st.guide = gui; st.rarity = rarity; st.category = category
	st.samples = (st.samples or 0) + 1; if not st.firstSeenAt or st.firstSeenAt == 0 then st.firstSeenAt = nowSec end; st.updatedAt = nowSec

	local uHr, churn = st.unitsBoughtPerHr or 0, st.churnPerHr or 0
	local bidTight = (bid > 0 and ask > 0) and math.clamp(bid / ask, 0, 1) or 0
	local dScore = math.clamp(math.min(35, churn * 1.6) + math.min(30, uHr * 0.8) + (bid > 0 and (12 + bidTight * 13) or 0) + (mkt > 0 and rec > 0 and 10 or 0) + (Algo.IsHot(info.Key, info) and 12 or 0), 0, 100)
	st.demandScore = math.floor(dScore + 0.5); st.gemVolPerHr = math.floor(uHr * refPx)
	st.hoursSupply = (listed > 0) and (listed / math.max(0.15, uHr + churn * 0.25)) or 0
	if dScore >= 75 then st.demandLabel = "EXTREME"; st.demandCol = Color3.fromRGB(56, 232, 145)
	elseif dScore >= 52 then st.demandLabel = "HIGH"; st.demandCol = Color3.fromRGB(95, 215, 140)
	elseif dScore >= 30 then st.demandLabel = "MODERATE"; st.demandCol = Color3.fromRGB(246, 198, 72)
	elseif dScore >= 14 then st.demandLabel = "LOW"; st.demandCol = Color3.fromRGB(255, 148, 68)
	else st.demandLabel = "DEAD"; st.demandCol = Color3.fromRGB(240, 82, 92) end

	return inferredTrades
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
-- 5. Technical Indicators + Confidence Engine + Anti-Manipulation Shield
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
	local ah, mh, lh = type(st.askHist) == "table" and st.askHist or {}, type(st.mktHist) == "table" and st.mktHist or {}, type(st.listedHist) == "table" and st.listedHist or {}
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

-- Per-Item Entry Confidence Score (0..100)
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

-- ============================================================================
-- 6. Sector Pulse, Focused Map & Compounding Policy
-- ============================================================================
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

function Algo.ComputeAdaptivePolicy(pd: any, ex: any, memCfg: any, learningDb: any, marketPulse: any?, actSum: any?): any
	memCfg = memCfg or {}
	local liquid = tonumber(pd and pd.gems) or 0
	local manualCap = tonumber(memCfg.manualGemBudget) or 0
	local sesNet = tonumber(learningDb and learningDb.sessionNetCache) or 0
	local compCap = (manualCap > 0 and memCfg.compoundBudget == true) and math.max(manualCap, manualCap + math.max(0, sesNet)) or manualCap
	local effCap = (compCap > 0) and math.min(liquid, compCap) or liquid
	local slotCap, slotsUsed = (ex and tonumber(ex.SlotCap)) or 3, (ex and tonumber(ex.SlotsUsed)) or 0
	local freeSlots = math.max(0, slotCap - slotsUsed)

	local ledger = (learningDb and type(learningDb.ledger) == "table") and learningDb.ledger or {}
	local recentLosses = 0
	for i = math.max(1, #ledger - 4), #ledger do if ledger[i] and (ledger[i].buy or 0) > 0 and (ledger[i].net or 0) < 0 then recentLosses += 1 end end

	local rawMode = memCfg.mode or "OVERDRIVE"
	local resolvedMode = rawMode
	local globBP = (marketPulse and marketPulse.globalBuyPressure) or 50
	local tradesPerMin = (actSum and actSum.tradesPerMin) or 1.0
	if rawMode == "AUTO" then
		if recentLosses >= 2 or effCap < 40000 then resolvedMode = "SAFE"
		elseif globBP >= 56 and slotCap <= 4 and effCap >= 40000 then resolvedMode = "REACTIVE_FAST"
		elseif slotCap <= 3 or freeSlots >= 2 then resolvedMode = "OVERDRIVE"
		else resolvedMode = "PROFIT" end
	end

	local preset = Algo.GetEffectivePreset(resolvedMode, learningDb)
	local allowHighFee = (effCap >= 500000)
	local reserveFloor = math.clamp(math.floor(effCap * 0.08), 2500, allowHighFee and 60000 or 20000)
	local maxPctPerSlot = preset.maxBudgetPct or math.clamp(math.floor(100 / math.max(2, slotCap)), 18, 42)
	if recentLosses >= 2 then maxPctPerSlot = math.min(maxPctPerSlot, 22) end

	local minRoi = preset.minRoiPct
	if tradesPerMin >= 2.5 and globBP >= 55 then minRoi = math.max(5, minRoi - 1.5)
	elseif tradesPerMin < 0.5 or globBP <= 38 then minRoi += 2.0 end
	if recentLosses >= 2 then minRoi += 4 end

	local minConf = preset.minConfidence or 58
	if memCfg.strictConfidence then minConf = math.max(minConf, 68) end

	local slotPressure = math.clamp(slotsUsed / math.max(1, slotCap), 0, 1)
	return {
		rawMode = rawMode, resolvedMode = resolvedMode, preset = preset, effCap = effCap,
		reserveFloor = reserveFloor, maxPctPerSlot = maxPctPerSlot, minRoiPct = minRoi, minConfidence = minConf,
		allowHighFee = allowHighFee, slotPressure = slotPressure, hourBoost = Algo.GetHourlyLiquidityFactor(learningDb, os.time()),
		tLiqMin = (slotsUsed >= slotCap) and math.max(12, math.floor(preset.tLiqMin * 0.78)) or preset.tLiqMin,
		maxStopLossPct = preset.maxStopLossPct, sessionStopPct = 14, maxListed = preset.maxListed,
		bidDisc = preset.bidDisc, sellMult = preset.sellMult - (slotPressure * 0.03),
		snipeMaxRatio = preset.snipeMaxRatio, undercutCushion = preset.undercutCushion,
		bidTtlSec = preset.bidTtlSec, reserveSlot = preset.reserveSlot, requireMarket = preset.requireMarket,
		allowDualSide = preset.allowDualSide and slotCap >= 4,
		exactOnly = (preset.exactOnly == true) or (memCfg.exactFastOnly == true),
		steadyOnly = (preset.steadyOnly == true), overdrive = (preset.overdrive == true),
		avoidEmptyAndFlooded = (memCfg.avoidEmptyAndFlooded ~= false),
		allowOppGrab = (memCfg.allowOppGrab ~= false),
		globalBuyPressure = globBP, tradesPerMin = tradesPerMin,
	}
end

local function computeKellyFraction(pWin: number, profitGems: number, riskGems: number, maxCapFrac: number): number
	if profitGems <= 0 or riskGems <= 0 then return math.min(0.14, maxCapFrac) end
	local b = profitGems / riskGems
	return math.clamp(((pWin * b - (1 - pWin)) / math.max(0.05, b)) * 0.35, math.min(0.10, maxCapFrac), maxCapFrac)
end

-- Uses perf.sellBias + Multi-Unit Bid Probe
function Algo.PickBestSellPrice(buyPrice: number, qty: number, info: any, st: any, ex: any?, ctx: any, pol: any, fallbackTarget: number, isInvSell: boolean?, perf: any?): (number?, string, number)
	local ask, bid, mkt = st and (tonumber(st.ask) or 0) or 0, st and (tonumber(st.bid) or 0) or 0, st and (tonumber(st.market) or 0) or 0
	if bid > 0 and ctx and ctx.calcNetProfit then
		local probeQty = (info and info.Kind == "fungible" and qty > 2) and math.min(2, qty) or qty
		local bidNet = ctx.calcNetProfit(buyPrice, bid, probeQty, info, ex)
		local roi = (buyPrice > 0) and (bidNet / math.max(1, buyPrice * probeQty) * 100) or 100
		if bidNet > 0 and (isInvSell or roi >= math.max(4, (pol and pol.minRoiPct or 8) * 0.70)) then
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
		local minProfitSell = math.ceil(((buyPrice * qty * 1.04) + ctx.getSellFee(info, qty, ex)) / (math.max(1, qty) * (1 - ctx.getTaxRate(ex))))
		adjTarget = math.max(adjTarget, minProfitSell)
	end
	return adjTarget, "LIST_TARGET", qty
end

-- ============================================================================
-- 7. Market Cell Analyzer (Confidence Gate + Fake-Market Shield + Quota Guard)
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

	-- Anti-Manipulation & Illiquid Trap Shield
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
	local totalTrades = (perf.sellFills or 0) + (perf.sellLiqs or 0)
	local itemWR = ((perf.sellFills or 0) + 2.0) / (totalTrades + 3.5)
	local maxSlotCapFrac = (pol.maxPctPerSlot or 35) / 100
	local remLimit, groupCap = ctx.getRemainingGroupLimit(info, ex)
	local sigma = math.clamp(ind.atrPct / 100, 0.02, 0.25)
	local reservationPrice = math.max(1, math.floor(anchorFair - (pol.slotPressure or 0) * ((pol.preset and pol.preset.gammaRisk) or 0.30) * (sigma ^ 2) * anchorFair * 6))

	local function pickBundleQty(unitBuy: number, isInstant: boolean, allocFrac: number): number
		if info.Kind ~= "fungible" or info.FeeClass == "unit" or unitBuy <= 0 then return 1 end
		local afford = math.max(1, math.floor(math.max(1000, math.floor((ctx.usableBudget or 0) * allocFrac)) / unitBuy))
		local fastCap = (st.key == "stack:ekey") and 15 or ((st.key == "stack:egg" or st.key == "stack:mtoken") and 5 or 8)
		local liqCap = isInstant and math.max(1, math.min(3, math.floor(math.max(1, listed) * 0.1))) or math.max(1, math.min(fastCap, math.floor(math.max(20, listed) * 0.05)))
		return math.clamp(math.min(afford, math.max(1, remLimit), liqCap), 1, fastCap)
	end

	local adjBidDisc = math.clamp(pol.bidDisc + (perf.bidBias or 0), 0.68, 0.90)
	local dispBuy = (ask > 0 and ask <= math.floor(anchorFair * 0.90)) and ask or math.max(1, math.floor(reservationPrice * adjBidDisc))
	local dispSell = (ask > 1 and listed >= 25) and (ask - 1) or math.max(dispBuy + 1, math.floor(reservationPrice * (pol.sellMult + (perf.sellBias or 0))))
	local dispQty = pickBundleQty(dispBuy, false, maxSlotCapFrac)
	local dispNet, dispFee, dispTax = ctx.calcNetProfit(dispBuy, dispSell, dispQty, info, ex)
	local dispRoi = (dispBuy > 0) and (dispNet / math.max(1, dispBuy * dispQty) * 100) or 0
	local _, dispEstSec = ctx.estimateSellTime(st, perf, dispSell, math.max(1, anchorFair), hot, pol.preset and pol.preset.timeScale or 1.0)
	local dispScoreHr = (dispNet > 0) and ((dispNet * (demandScore / 100 + 0.2)) / math.max(dispEstSec / 3600, 0.08)) or 0
	local thought, thoughtCol, thoughtDesc, blockSnipe = Algo.ClassifyThought(st, ind, anchorFair, hot, dispNet > 0, isTrap)

	local marketRow = {
		tag = tag, key = st.key, name = info.Name, kind = info.Kind, feeClass = info.FeeClass,
		rarity = rarity, rarCol = rarCol, category = category, catCol = catCol, g = gVal, l = lVal, qty = dispQty, hot = hot,
		ask = ask, bid = bid, market = mkt, recent = rec, guide = gui, listed = listed, forSale = forSale, fairRef = anchorFair,
		demandScore = demandScore, demandLabel = st.demandLabel or "LOW", demandCol = st.demandCol or Color3.fromRGB(255, 148, 68),
		confidence = confidence, unitsBoughtPerHr = unitsBoughtPerHr, gemVolPerHr = gemVolPerHr, hoursSupply = hoursSupply, churnPerHr = churnPerHr, buyPressurePct = buyPressurePct,
		thought = thought, thoughtCol = thoughtCol, thoughtDesc = thoughtDesc, ind = ind,
		buyPrice = dispBuy, sellPrice = dispSell, netProfit = dispNet, fee = dispFee, tax = dispTax, roiPct = dispRoi,
		estCycleSec = dispEstSec, scorePerHr = dispScoreHr, updatedAt = st.updatedAt or 0, stale = (staleAgeSec > 5400), xGrade = (xGradeTag ~= nil), isTrap = isTrap,
	}

	if staleAgeSec > 5400 or isTrap then return marketRow, nil end
	if memCfg.rarityAllowBuy and memCfg.rarityAllowBuy[rarity] == false then return marketRow, nil end
	if memCfg.categoryAllow and memCfg.categoryAllow[category] == false then return marketRow, nil end
	if not pol.allowHighFee and (info.FeeClass == "unit" or info.FeeClass == "divine") then return marketRow, nil end
	if remLimit <= 0 or os.time() < (perf.cooldownUntil or 0) then return marketRow, nil end
	if ask > 0 and priorRef > 0 and ask > (priorRef * 2.5) then return marketRow, nil end

	local customTarget = memCfg.priceTargets and memCfg.priceTargets[st.key] or nil
	local targetMatched = (customTarget and customTarget.buyAt and ask > 0 and listed > 0 and ask <= customTarget.buyAt)

	-- Strict Confidence Gate (Don't buy until market cell is analyzed & confident!)
	local unitFee = ctx.getSellFee(info, 1, ex)
	local reqConf = (unitFee >= 10000) and math.max(pol.minConfidence or 58, 72) or (pol.minConfidence or 58)
	if not targetMatched and confidence < reqConf then return marketRow, nil end

	if not targetMatched then
		if pol.avoidEmptyAndFlooded and (listed == 0 or thought == "NO SUPPLIES" or thought == "OVERSUPPLIED") then return marketRow, nil end
		if pol.steadyOnly and (demandScore < 45 or ind.atrPct > 10.5 or thought == "FAST • SWINGING" or thought == "RARE • SLOW SELL") then return marketRow, nil end
	end

	local minPrice = math.max(unitFee * 8, (pol.resolvedMode == "SAFE") and 8000 or 4000)
	if not targetMatched and (anchorFair <= 0 or anchorFair < minPrice) then return marketRow, nil end

	-- GroupLimits 80% Quota Protector (save last 20% of 4h quota for >=15% ROI!)
	local effMinRoi = hot and math.max(6.0, pol.minRoiPct - 3) or pol.minRoiPct
	if groupCap and groupCap > 0 and (remLimit / groupCap) <= 0.20 then
		effMinRoi = math.max(effMinRoi, 15)
	end

	local hasDemandProof = (bid > 0) or (mkt > 0 and rec > 0) or (demandScore >= 35) or hot or targetMatched
	local totals = (learningDb and learningDb.totals) or {}
	local ucbExplore = 1.0 + math.min(0.25, 0.12 * math.sqrt(math.log(math.max(2, (totals.wins or 0) + (totals.losses or 0)) + 2) / math.max(1, totalTrades)))
	local cushion = math.max(pol.undercutCushion, math.min(0.12, sigma * 0.95))
	local bpBoost = (buyPressurePct >= 60) and 1.14 or ((buyPressurePct <= 35) and 0.85 or 1.0)
	local catBoost = (ctx.catMomentum and ctx.catMomentum[category]) or 1.0
	local hrBoost = pol.hourBoost or 1.0
	local timeScale = (pol.preset and pol.preset.timeScale) or 1.0
	local bestCand: any = nil

	-- Strategy 1: Instant Cross-Book Arbitrage
	if ask > 0 and bid > ask and listed > 0 then
		local qty = pickBundleQty(ask, true, maxSlotCapFrac)
		local net, fee, tax = ctx.calcNetProfit(ask, bid, qty, info, ex)
		if net > 0 and (net / math.max(1, ask * qty) * 100) >= 2 then
			bestCand = table.clone(marketRow)
			bestCand.qty = qty; bestCand.action = "ARB"; bestCand.actionLabel = "INSTANT WIN"; bestCand.strategyTag = "REACTIVE"
			bestCand.buyPrice = ask; bestCand.sellPrice = bid; bestCand.netProfit = net; bestCand.fee = fee; bestCand.tax = tax
			bestCand.roiPct = net / math.max(1, ask * qty) * 100; bestCand.pFill = 0.98; bestCand.estCycleSec = 60
			bestCand.scorePerHr = (net * 0.98) / 0.04; bestCand.maxAllowedSpend = math.max(1000, math.floor((ctx.usableBudget or 0) * maxSlotCapFrac)); bestCand.isSlow = false
		end
	end

	-- Strategy 2: Exact-Price Live Ask Snipe
	local snipeCeiling = math.max(math.floor(anchorFair * pol.snipeMaxRatio), math.floor(ind.bbLo * 1.02))
	if not blockSnipe and hasDemandProof and ask > 0 and listed > 0 and (targetMatched or ask <= snipeCeiling or ind.bottomReversal or ind.squeeze or xGradeTag ~= nil) then
		local sellTarget = pol.exactOnly and math.floor(anchorFair) or Algo.AvoidRoundWall(math.floor(reservationPrice * (ind.squeeze and math.max(pol.sellMult, 1.04) or pol.sellMult) * (1 + (perf.sellBias or 0))), false)
		if bid > 0 then
			local bNet = ctx.calcNetProfit(ask, bid, 1, info, ex)
			if bNet > 0 and (bNet / ask * 100) >= effMinRoi then sellTarget = bid end
		end
		local unitNet = ctx.calcNetProfit(ask, sellTarget, 1, info, ex)
		local kFrac = computeKellyFraction(itemWR, unitNet, math.max(1, math.floor(ask * math.max(0.04, sigma))), maxSlotCapFrac)
		if (perf.consecLoss or 0) == 1 then kFrac *= 0.5 end

		local qty = pickBundleQty(ask, true, kFrac)
		local net, fee, tax = ctx.calcNetProfit(ask, sellTarget, qty, info, ex)
		local cushionNet = ctx.calcNetProfit(ask, math.floor(sellTarget * (1 - cushion)), qty, info, ex)
		local roi = (net / math.max(1, ask * qty)) * 100
		local feeMult = (fee > 0) and (net / fee) or 10

		if ((net > 0 and roi >= effMinRoi and cushionNet >= 0) or (targetMatched and net > 0)) and (unitFee < 5000 or feeMult >= 1.5) then
			local pSell, estSellSec = ctx.estimateSellTime(st, perf, sellTarget, anchorFair, hot, timeScale)
			local ev = (net * pSell) - ((1 - pSell) * ask * qty * 0.04)
			if ev > 0 then
				local mult = (ind.squeeze and 1.25 or 1.0) * (xGradeTag and 1.18 or 1.0) * (targetMatched and 1.40 or 1.0) * ((pol.overdrive and estSellSec <= 900) and 1.12 or 1.0)
				local score = (ev / math.max(estSellSec / 3600, 0.06)) * mult * ucbExplore * bpBoost * catBoost * hrBoost
				if not bestCand or score > bestCand.scorePerHr then
					bestCand = table.clone(marketRow)
					bestCand.qty = qty; bestCand.action = "SNIPE"
					bestCand.strategyTag = xGradeTag or (ind.bottomReversal and "SNIPER" or (ind.atrPct <= 9.5 and demandScore >= 45 and "STEADY" or "REACTIVE"))
					bestCand.actionLabel = targetMatched and "TARGET SNIPE" or (ind.squeeze and "SQUEEZE BUY" or (xGradeTag and "X-GRADE SNIPE" or "EXACT ASK BUY"))
					bestCand.buyPrice = ask; bestCand.sellPrice = sellTarget; bestCand.netProfit = net; bestCand.fee = fee; bestCand.tax = tax
					bestCand.roiPct = roi; bestCand.pFill = pSell; bestCand.estCycleSec = estSellSec; bestCand.scorePerHr = score
					bestCand.maxAllowedSpend = math.max(1000, math.floor((ctx.usableBudget or 0) * kFrac)); bestCand.isSlow = (estSellSec >= 2400)
				end
			end
		end
	end

	-- Strategy 3: Self-Tuned Spread Bid
	if not pol.exactOnly and os.time() >= (perf.bidCooldownUntil or 0) and hasDemandProof and (not pol.requireMarket or mkt > 0 or hot) then
		local exitRef = (ask > 1 and listed >= 25) and (ask - 1) or reservationPrice
		local exitSell = Algo.AvoidRoundWall((ask > 1) and math.min(ask - 1, math.floor(exitRef * pol.sellMult * (1 + (perf.sellBias or 0)))) or math.floor(exitRef * pol.sellMult), false)
		local halfSpread = math.max(1 - adjBidDisc, sigma * 1.15)
		if ind.er < 0.35 then halfSpread = math.max(0.11, halfSpread - 0.02) end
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
			if net > 0 and roi >= effMinRoi and cushionNet >= 0 and (unitFee < 5000 or (net / math.max(1, fee)) >= 1.5) then
				local pBid, estBidSec = ctx.estimateBidAccept(st, perf, targetBid, anchorFair, hot)
				local pSell, estSellSec = ctx.estimateSellTime(st, perf, exitSell, anchorFair, hot, timeScale)
				local totalSec = estBidSec + estSellSec
				local ev = (net * pBid * pSell) - ((1 - pSell) * targetBid * qty * 0.03)
				if ev > 0 then
					local sTag = (ind.atrPct <= 9.5 and demandScore >= 45 and (targetBid * qty) <= (ctx.usableBudget or 0) * 0.26) and "STEADY" or "PROFIT"
					local score = (ev / math.max(totalSec / 3600, 0.08)) * ((bid > 0 and (bid / targetBid) >= 0.90) and 1.18 or 1.0) * (((perf.bidFills or 0) >= 2) and 1.15 or 1.0) * ucbExplore * bpBoost * catBoost * hrBoost
					if not bestCand or score > bestCand.scorePerHr then
						bestCand = table.clone(marketRow)
						bestCand.qty = qty; bestCand.action = "BID"; bestCand.strategyTag = sTag; bestCand.actionLabel = (sTag == "STEADY") and "STEADY BID" or "PROFIT BID"
						bestCand.buyPrice = targetBid; bestCand.sellPrice = exitSell; bestCand.netProfit = net; bestCand.fee = fee; bestCand.tax = tax
						bestCand.roiPct = roi; bestCand.pFill = pBid * pSell; bestCand.estCycleSec = totalSec; bestCand.scorePerHr = score
						bestCand.maxAllowedSpend = math.max(1000, math.floor((ctx.usableBudget or 0) * kFrac)); bestCand.isSlow = (totalSec >= 2700)
					end
				end
			end
		end
	end

	return marketRow, bestCand
end

-- Wash/Self-Competition Guard included in Candidate Router
function Algo.PickNextCandidate(rankedOpps: { any }, activeByKey: { [string]: boolean }, slowCount: number, slotCap: number, slotsUsed: number, freeSlots: number, usableBudget: number, pol: any, activeSellFloorByKey: { [string]: number }?): any?
	for _, cand in ipairs(rankedOpps or {}) do
		local totalCost = cand.buyPrice * (cand.qty or 1)
		local canStack = pol.allowDualSide and cand.hot and (slotsUsed < slotCap - 1)
		if (not activeByKey[cand.key] or canStack) and totalCost <= cand.maxAllowedSpend and totalCost <= usableBudget then
			local ownSellFloor = activeSellFloorByKey and activeSellFloorByKey[cand.key]
			local washBlocked = ownSellFloor and cand.buyPrice >= math.floor(ownSellFloor * 0.85)
			if not washBlocked and (cand.action ~= "BID" or freeSlots > pol.reserveSlot) then
				local slowBlocked = cand.isSlow and ((slotCap <= 4 and slowCount >= 1) or (pol.overdrive and freeSlots == 1 and slowCount >= 1))
				if not slowBlocked then return cand end
			end
		end
	end
	return nil
end

-- Idle-Slot Profitable Price Discovery Engine (0-Fee Buy Probes ONLY at Profitable Prices!)
function Algo.PickProbeCandidate(allRows: { any }, activeByKey: { [string]: boolean }, activeSellFloorByKey: { [string]: number }?, usableBudget: number, ex: any?, pol: any, memCfg: any, ctx: any): any?
	if usableBudget < 5000 then return nil end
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
									if net >= 500 and roi >= math.max(10, pol.minRoiPct) then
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
-- 8. Live Condition Evaluator + Upward Trailing Lock + Probe TTL
-- ============================================================================
function Algo.EvaluateActivePosition(off: any, pos: any, st: any?, ex: any?, pol: any, topOpp: any?, slotsFull: boolean, nowMsec: number, ctx: any): (string?, number?, string?)
	if not off or (off.Status ~= "open" and off.Status ~= "pending") then return nil, nil, nil end
	local info = ctx.parseKey(off.ItemKey); if not info then return nil, nil, nil end

	local createdMs = (pos and pos.createdAtMs) or off.CreatedAtMs or nowMsec
	local inTradeSec = math.max(0, (nowMsec - createdMs) / 1000)
	local ask, bid, mkt, listed = st and (tonumber(st.ask) or 0) or 0, st and (tonumber(st.bid) or 0) or 0, st and (tonumber(st.market) or 0) or 0, st and (tonumber(st.listed) or 0) or 0
	local dScore, fairRef = st and (tonumber(st.demandScore) or 35) or 35, (mkt > 0 and mkt) or (ask > 0 and ask) or (pos and pos.targetSell) or off.Price

	if off.Side == "buy" and (off.Filled or 0) < (off.Qty or 1) and (off.ItemsBox or 0) == 0 and off.Status == "open" then
		-- Instant pre-emption of Idle Probes when real high-confidence opportunity arrives!
		if pos and pos.isProbe then
			if slotsFull and topOpp and topOpp.key ~= off.ItemKey then return "OPP_GRAB_CANCEL", nil, "Pre-empting Probe for " .. topOpp.name end
			if inTradeSec >= 130 then return "CANCEL_BUY", nil, "Probe TTL completed" end
		end
		if st and (st.samples or 0) >= 2 then
			local ind = Algo.ComputeIndicators(st, math.max(1, fairRef))
			local thought, _, _, bearish = Algo.ClassifyThought(st, ind, fairRef, Algo.IsHot(off.ItemKey, info), true, false)
			if bearish or (pol.avoidEmptyAndFlooded and (listed == 0 or thought == "OVERSUPPLIED")) then return "CANCEL_BUY", nil, "Market turned " .. thought end
			if bid > off.Price and inTradeSec >= 45 and ctx.calcNetProfit(bid + 1, (pos and pos.targetSell) or fairRef, 1, info, ex) <= 0 then
				return "CANCEL_BUY", nil, "Outbid above profitable price"
			end
		end
		if slotsFull and topOpp and pol.allowOppGrab ~= false and inTradeSec >= 30 then
			local curScore = (pos and pos.predNet and pos.predSellSec) and (pos.predNet / math.max(pos.predSellSec / 3600, 0.1)) or 0
			if topOpp.key ~= off.ItemKey and topOpp.scorePerHr >= math.max(15000, curScore * 1.55) then return "OPP_GRAB_CANCEL", nil, "Opportunity Grab -> " .. topOpp.name end
		end
		if inTradeSec >= (pol.bidTtlSec or 300) then return "CANCEL_BUY", nil, "Buy offer timed out" end
		return nil, nil, nil
	end

	if off.Side == "sell" and off.Status == "open" and pos and pos.buyPrice ~= nil then
		local activeMs = pos.activeAtMs or off.ActiveAtMs or createdMs; if nowMsec < activeMs then return nil, nil, nil end
		local activeSec, qty = (nowMsec - activeMs) / 1000, math.max(1, (off.Qty or 1) - (off.Filled or 0))
		local sellFee = ctx.getSellFee(info, qty, ex)
		local minRepriceNet = math.max(400, math.floor(pos.buyPrice * qty * 0.04))

		-- Fee-Aware Upward Trailing Profit Lock when Market & Ask rally sharply!
		if not pos.isInvSell and ask > math.floor(off.Price * 1.15) and mkt > math.floor(off.Price * 1.12) and activeSec >= 120 then
			local trailPx = Algo.AvoidRoundWall(math.min(ask - 1, math.floor(mkt * 0.98)), false)
			local extraGain = ctx.calcNetProfit(pos.buyPrice, trailPx, qty, info, ex) - ctx.calcNetProfit(pos.buyPrice, off.Price, qty, info, ex)
			if extraGain >= (sellFee * 4) then
				return "REPRICE_SELL", trailPx, "Trailing UP (+4x Fee gain) -> " .. tostring(trailPx)
			end
		end

		if bid > 0 and bid < off.Price then
			local bidNet = ctx.calcNetProfit(pos.buyPrice, bid, qty, info, ex)
			local roiBid = (pos.buyPrice > 0) and (bidNet / (pos.buyPrice * qty) * 100) or 100
			if pos.isInvSell or (bidNet >= minRepriceNet and roiBid >= math.max(5, (pol.minRoiPct or 8) * 0.65)) then
				return "REPRICE_SELL", bid, "Taking profitable Buyer Bid @ " .. tostring(bid)
			end
		end

		local repriceStage = pos.repriceStage or 0
		if ask > 0 and ask < off.Price and activeSec >= 60 then
			if not (repriceStage >= 2 and activeSec < 300 and ((off.Price - ask) / math.max(1, off.Price)) < 0.04) then
				local ind = st and Algo.ComputeIndicators(st, math.max(1, fairRef)) or nil
				if (ind and ind.supplyRising) or dScore < 45 or activeSec >= 600 then
					local stepPrice = pol.exactOnly and ask or (ask - 1)
					if (pos.isInvSell or ctx.calcNetProfit(pos.buyPrice, stepPrice, qty, info, ex) >= minRepriceNet) and stepPrice < off.Price and stepPrice >= 1 then
						return "REPRICE_SELL", stepPrice, "Live undercut match -> " .. tostring(stepPrice)
					elseif activeSec >= (pol.tLiqMin or 30) * 45 then
						local be = math.ceil(((pos.buyPrice * qty) + sellFee) / (qty * (1 - ctx.getTaxRate(ex))))
						if be < off.Price and be >= 1 then return "REPRICE_SELL", be, "Break-Even step-down -> " .. tostring(be) end
					end
				end
			end
		end

		if slotsFull and not pos.isInvSell and topOpp and pol.allowOppGrab ~= false and activeSec >= 300 and topOpp.key ~= off.ItemKey and bid > 0 then
			local curEstRate = (pos.predNet and pos.predSellSec) and (pos.predNet / math.max(pos.predSellSec / 3600, 0.25)) or 0
			if topOpp.scorePerHr >= math.max(25000, curEstRate * 1.9) and bid >= math.floor(pos.buyPrice * (1 - (pol.maxStopLossPct or 6) / 100)) and bid < off.Price then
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

return Algo
