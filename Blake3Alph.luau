--!optimize 2
--!native
-- Module 1: Blake3Alph.luau (Alephium Double-BLAKE3 PoW Kernel, Single-Chunk 326B Header + 32B Outer)
-- Dual-entry module:
--   1) Actor worker mode when invoked via run_on_actor(actor, src, slotKey, sharedKey, runId, commId)
--   2) Engine API module when loaded via loadstring(src)()

local bxor = bit32.bxor
local band = bit32.band
local bor = bit32.bor
local lshift = bit32.lshift
local rshift = bit32.rshift
local rrotate = bit32.rrotate
local HAS_BYTESWAP = (type(bit32.byteswap) == "function")

local function bswap32(w: number): number
	if HAS_BYTESWAP then
		return bit32.byteswap(w)
	end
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

local MASK_32 = 0xFFFFFFFF
local DEFAULT_B3_ALPH_WEIGHT = 1.0

-- Official Alephium mainnet block #0->0 test vector (326-byte header split into 24B nonce + 302B blob)
local KAT_BLOB_HEX = "000700000000000125f0dbcf6b1c1a85f7c9b3f8406edf5f3c37d36f591dafce51b5000000000000dbceae7085bfb79366cfc04a78ead74588b46200700978383a3a000000000001091a98cbbce32c98ed3f885dbf035cb07eab4e4f6deefd200bef00000000000107db68a7e665f0a2322c07b49a038faaa7948e6499452e1480d000000000000121d620073a6f58e4dede66d18102238b12d744e1c48dcc5301b1000000000000bafef0f09e8bd2ab06fc83bd5c24d35fbe2aafb3819d35dca332000000000000934bcc7afd48d92ccb30b9a08dbbcdf90220fcf1fdd1f61d7a638eb6d4decc3be1b4597f4b80cf3e2b7492e85897e176ad4a06bfae62e5816d4bad03e630cd9170c7fb3cc312562623cf27c0241c13a89b221640279287c45c37000001a1a1e9d8101b01a3e1"
local KAT_NONCE_PREFIX_HEX = "696c00000000000000000000000000002df12f92" -- bytes 0..15 + bytes 20..23
local KAT_NONCE_U32 = 0x733c0500 -- bytes 16..19 LE ("00053c73")
local KAT_EXPECTED_NONCE24_HEX = "696c000000000000000000000000000000053c732df12f92"
local KAT_EXPECTED_HASH_HEX = "0000000000000a991cd2c18e54281fbb48673c572fbc43a66f52cbbf5ea45da0"
local KAT_TARGET_HEX = "1b01a3e1"

-- BLAKE3 IV
local IV0, IV1, IV2, IV3 = 0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A
local IV4, IV5, IV6, IV7 = 0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19

local CHUNK_START = 1
local CHUNK_END   = 2
local ROOT        = 8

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
	local idx = 1
	for i = 1, len, 2 do
		out[idx] = tonumber(clean:sub(i, i + 1), 16) or 0
		idx = idx + 1
	end
	return out
end

-- Alephium target comparison is UNSIGNED 256-bit BIG-ENDIAN (byte 0 = MSB, byte 31 = LSB)
local function buildTargetWordsBE(targetHex: string): { number }
	local words = table.create(8, 0)
	local raw = hexToBytes(targetHex)
	local tBytes = table.create(32, 0)
	if raw and #raw == 4 then
		-- Compact bits: [size, m2, m1, m0]
		local sz = raw[1]
		local mant = bor(bor(lshift(raw[2], 16), lshift(raw[3], 8)), raw[4])
		local shiftBytes = sz - 3
		if shiftBytes >= 0 and shiftBytes <= 29 then
			local startIdx = 32 - sz + 1 -- 1-based position of m2
			if startIdx >= 1 and startIdx <= 32 then tBytes[startIdx] = raw[2] end
			if startIdx + 1 >= 1 and startIdx + 1 <= 32 then tBytes[startIdx + 1] = raw[3] end
			if startIdx + 2 >= 1 and startIdx + 2 <= 32 then tBytes[startIdx + 2] = raw[4] end
		elseif shiftBytes < 0 then
			local mShift = rshift(mant, (-shiftBytes) * 8)
			tBytes[30] = band(rshift(mShift, 16), 0xFF)
			tBytes[31] = band(rshift(mShift, 8), 0xFF)
			tBytes[32] = band(mShift, 0xFF)
		end
	elseif raw and #raw == 32 then
		for i = 1, 32 do tBytes[i] = raw[i] end
	elseif raw and #raw > 0 and #raw < 32 then
		local off = 32 - #raw
		for i = 1, #raw do tBytes[off + i] = raw[i] end
	end
	for i = 1, 8 do
		local o = (i - 1) * 4 + 1
		words[i] = bor(
			bor(lshift(tBytes[o], 24), lshift(tBytes[o + 1], 16)),
			bor(lshift(tBytes[o + 2], 8), tBytes[o + 3])
		)
	end
	return words
end

-- Compare 8 BLAKE3 LE output words against 8 BIG-ENDIAN target words
local function hashMeetsTargetBE(
	o0: number, o1: number, o2: number, o3: number,
	o4: number, o5: number, o6: number, o7: number,
	tWords: { number }
): boolean
	local hw = bswap32(o0); local tw = tWords[1]; if hw < tw then return true elseif hw > tw then return false end
	hw = bswap32(o1); tw = tWords[2]; if hw < tw then return true elseif hw > tw then return false end
	hw = bswap32(o2); tw = tWords[3]; if hw < tw then return true elseif hw > tw then return false end
	hw = bswap32(o3); tw = tWords[4]; if hw < tw then return true elseif hw > tw then return false end
	hw = bswap32(o4); tw = tWords[5]; if hw < tw then return true elseif hw > tw then return false end
	hw = bswap32(o5); tw = tWords[6]; if hw < tw then return true elseif hw > tw then return false end
	hw = bswap32(o6); tw = tWords[7]; if hw < tw then return true elseif hw > tw then return false end
	hw = bswap32(o7); tw = tWords[8]; if hw < tw then return true elseif hw > tw then return false end
	return true
end

local function blake3WordsToHex(
	o0: number, o1: number, o2: number, o3: number,
	o4: number, o5: number, o6: number, o7: number
): string
	return format(
		"%08x%08x%08x%08x%08x%08x%08x%08x",
		bswap32(o0), bswap32(o1), bswap32(o2), bswap32(o3),
		bswap32(o4), bswap32(o5), bswap32(o6), bswap32(o7)
	)
end

local function u32ToHexLE(w: number): string
	return format(
		"%02x%02x%02x%02x",
		band(w, 0xFF),
		band(rshift(w, 8), 0xFF),
		band(rshift(w, 16), 0xFF),
		band(rshift(w, 24), 0xFF)
	)
end

-- Unrolled 7-round BLAKE3 compression (returns 8 cv words)
-- Note: bit32.rrotate/bxor automatically mask inputs to 32 bits, while explicit band(..., MASK_32) keeps additions exact.
local function blake3Compress(
	cv0: number, cv1: number, cv2: number, cv3: number,
	cv4: number, cv5: number, cv6: number, cv7: number,
	m0: number, m1: number, m2: number, m3: number,
	m4: number, m5: number, m6: number, m7: number,
	m8: number, m9: number, m10: number, m11: number,
	m12: number, m13: number, m14: number, m15: number,
	blockLen: number, flags: number
): (number, number, number, number, number, number, number, number)
	local s0, s1, s2, s3   = cv0, cv1, cv2, cv3
	local s4, s5, s6, s7   = cv4, cv5, cv6, cv7
	local s8, s9, s10, s11 = IV0, IV1, IV2, IV3
	local s12, s13, s14, s15 = 0, 0, blockLen, flags

	-- Round 0: [0,1, 2,3, 4,5, 6,7, 8,9, 10,11, 12,13, 14,15]
	s0 = band(s0 + s4 + m0, MASK_32);   s12 = rrotate(bxor(s12, s0), 16);  s8 = band(s8 + s12, MASK_32);  s4 = rrotate(bxor(s4, s8), 12)
	s0 = band(s0 + s4 + m1, MASK_32);   s12 = rrotate(bxor(s12, s0), 8);   s8 = band(s8 + s12, MASK_32);  s4 = rrotate(bxor(s4, s8), 7)
	s1 = band(s1 + s5 + m2, MASK_32);   s13 = rrotate(bxor(s13, s1), 16);  s9 = band(s9 + s13, MASK_32);  s5 = rrotate(bxor(s5, s9), 12)
	s1 = band(s1 + s5 + m3, MASK_32);   s13 = rrotate(bxor(s13, s1), 8);   s9 = band(s9 + s13, MASK_32);  s5 = rrotate(bxor(s5, s9), 7)
	s2 = band(s2 + s6 + m4, MASK_32);   s14 = rrotate(bxor(s14, s2), 16);  s10 = band(s10 + s14, MASK_32); s6 = rrotate(bxor(s6, s10), 12)
	s2 = band(s2 + s6 + m5, MASK_32);   s14 = rrotate(bxor(s14, s2), 8);   s10 = band(s10 + s14, MASK_32); s6 = rrotate(bxor(s6, s10), 7)
	s3 = band(s3 + s7 + m6, MASK_32);   s15 = rrotate(bxor(s15, s3), 16);  s11 = band(s11 + s15, MASK_32); s7 = rrotate(bxor(s7, s11), 12)
	s3 = band(s3 + s7 + m7, MASK_32);   s15 = rrotate(bxor(s15, s3), 8);   s11 = band(s11 + s15, MASK_32); s7 = rrotate(bxor(s7, s11), 7)
	s0 = band(s0 + s5 + m8, MASK_32);   s15 = rrotate(bxor(s15, s0), 16);  s10 = band(s10 + s15, MASK_32); s5 = rrotate(bxor(s5, s10), 12)
	s0 = band(s0 + s5 + m9, MASK_32);   s15 = rrotate(bxor(s15, s0), 8);   s10 = band(s10 + s15, MASK_32); s5 = rrotate(bxor(s5, s10), 7)
	s1 = band(s1 + s6 + m10, MASK_32);  s12 = rrotate(bxor(s12, s1), 16);  s11 = band(s11 + s12, MASK_32); s6 = rrotate(bxor(s6, s11), 12)
	s1 = band(s1 + s6 + m11, MASK_32);  s12 = rrotate(bxor(s12, s1), 8);   s11 = band(s11 + s12, MASK_32); s6 = rrotate(bxor(s6, s11), 7)
	s2 = band(s2 + s7 + m12, MASK_32);  s13 = rrotate(bxor(s13, s2), 16);  s8 = band(s8 + s13, MASK_32);  s7 = rrotate(bxor(s7, s8), 12)
	s2 = band(s2 + s7 + m13, MASK_32);  s13 = rrotate(bxor(s13, s2), 8);   s8 = band(s8 + s13, MASK_32);  s7 = rrotate(bxor(s7, s8), 7)
	s3 = band(s3 + s4 + m14, MASK_32);  s14 = rrotate(bxor(s14, s3), 16);  s9 = band(s9 + s14, MASK_32);  s4 = rrotate(bxor(s4, s9), 12)
	s3 = band(s3 + s4 + m15, MASK_32);  s14 = rrotate(bxor(s14, s3), 8);   s9 = band(s9 + s14, MASK_32);  s4 = rrotate(bxor(s4, s9), 7)

	-- Round 1: [2,6, 3,10, 7,0, 4,13, 1,11, 12,5, 9,14, 15,8]
	s0 = band(s0 + s4 + m2, MASK_32);   s12 = rrotate(bxor(s12, s0), 16);  s8 = band(s8 + s12, MASK_32);  s4 = rrotate(bxor(s4, s8), 12)
	s0 = band(s0 + s4 + m6, MASK_32);   s12 = rrotate(bxor(s12, s0), 8);   s8 = band(s8 + s12, MASK_32);  s4 = rrotate(bxor(s4, s8), 7)
	s1 = band(s1 + s5 + m3, MASK_32);   s13 = rrotate(bxor(s13, s1), 16);  s9 = band(s9 + s13, MASK_32);  s5 = rrotate(bxor(s5, s9), 12)
	s1 = band(s1 + s5 + m10, MASK_32);  s13 = rrotate(bxor(s13, s1), 8);   s9 = band(s9 + s13, MASK_32);  s5 = rrotate(bxor(s5, s9), 7)
	s2 = band(s2 + s6 + m7, MASK_32);   s14 = rrotate(bxor(s14, s2), 16);  s10 = band(s10 + s14, MASK_32); s6 = rrotate(bxor(s6, s10), 12)
	s2 = band(s2 + s6 + m0, MASK_32);   s14 = rrotate(bxor(s14, s2), 8);   s10 = band(s10 + s14, MASK_32); s6 = rrotate(bxor(s6, s10), 7)
	s3 = band(s3 + s7 + m4, MASK_32);   s15 = rrotate(bxor(s15, s3), 16);  s11 = band(s11 + s15, MASK_32); s7 = rrotate(bxor(s7, s11), 12)
	s3 = band(s3 + s7 + m13, MASK_32);  s15 = rrotate(bxor(s15, s3), 8);   s11 = band(s11 + s15, MASK_32); s7 = rrotate(bxor(s7, s11), 7)
	s0 = band(s0 + s5 + m1, MASK_32);   s15 = rrotate(bxor(s15, s0), 16);  s10 = band(s10 + s15, MASK_32); s5 = rrotate(bxor(s5, s10), 12)
	s0 = band(s0 + s5 + m11, MASK_32);  s15 = rrotate(bxor(s15, s0), 8);   s10 = band(s10 + s15, MASK_32); s5 = rrotate(bxor(s5, s10), 7)
	s1 = band(s1 + s6 + m12, MASK_32);  s12 = rrotate(bxor(s12, s1), 16);  s11 = band(s11 + s12, MASK_32); s6 = rrotate(bxor(s6, s11), 12)
	s1 = band(s1 + s6 + m5, MASK_32);   s12 = rrotate(bxor(s12, s1), 8);   s11 = band(s11 + s12, MASK_32); s6 = rrotate(bxor(s6, s11), 7)
	s2 = band(s2 + s7 + m9, MASK_32);   s13 = rrotate(bxor(s13, s2), 16);  s8 = band(s8 + s13, MASK_32);  s7 = rrotate(bxor(s7, s8), 12)
	s2 = band(s2 + s7 + m14, MASK_32);  s13 = rrotate(bxor(s13, s2), 8);   s8 = band(s8 + s13, MASK_32);  s7 = rrotate(bxor(s7, s8), 7)
	s3 = band(s3 + s4 + m15, MASK_32);  s14 = rrotate(bxor(s14, s3), 16);  s9 = band(s9 + s14, MASK_32);  s4 = rrotate(bxor(s4, s9), 12)
	s3 = band(s3 + s4 + m8, MASK_32);   s14 = rrotate(bxor(s14, s3), 8);   s9 = band(s9 + s14, MASK_32);  s4 = rrotate(bxor(s4, s9), 7)

	-- Round 2: [3,4, 10,12, 13,2, 7,14, 6,5, 9,0, 11,15, 8,1]
	s0 = band(s0 + s4 + m3, MASK_32);   s12 = rrotate(bxor(s12, s0), 16);  s8 = band(s8 + s12, MASK_32);  s4 = rrotate(bxor(s4, s8), 12)
	s0 = band(s0 + s4 + m4, MASK_32);   s12 = rrotate(bxor(s12, s0), 8);   s8 = band(s8 + s12, MASK_32);  s4 = rrotate(bxor(s4, s8), 7)
	s1 = band(s1 + s5 + m10, MASK_32);  s13 = rrotate(bxor(s13, s1), 16);  s9 = band(s9 + s13, MASK_32);  s5 = rrotate(bxor(s5, s9), 12)
	s1 = band(s1 + s5 + m12, MASK_32);  s13 = rrotate(bxor(s13, s1), 8);   s9 = band(s9 + s13, MASK_32);  s5 = rrotate(bxor(s5, s9), 7)
	s2 = band(s2 + s6 + m13, MASK_32);  s14 = rrotate(bxor(s14, s2), 16);  s10 = band(s10 + s14, MASK_32); s6 = rrotate(bxor(s6, s10), 12)
	s2 = band(s2 + s6 + m2, MASK_32);   s14 = rrotate(bxor(s14, s2), 8);   s10 = band(s10 + s14, MASK_32); s6 = rrotate(bxor(s6, s10), 7)
	s3 = band(s3 + s7 + m7, MASK_32);   s15 = rrotate(bxor(s15, s3), 16);  s11 = band(s11 + s15, MASK_32); s7 = rrotate(bxor(s7, s11), 12)
	s3 = band(s3 + s7 + m14, MASK_32);  s15 = rrotate(bxor(s15, s3), 8);   s11 = band(s11 + s15, MASK_32); s7 = rrotate(bxor(s7, s11), 7)
	s0 = band(s0 + s5 + m6, MASK_32);   s15 = rrotate(bxor(s15, s0), 16);  s10 = band(s10 + s15, MASK_32); s5 = rrotate(bxor(s5, s10), 12)
	s0 = band(s0 + s5 + m5, MASK_32);   s15 = rrotate(bxor(s15, s0), 8);   s10 = band(s10 + s15, MASK_32); s5 = rrotate(bxor(s5, s10), 7)
	s1 = band(s1 + s6 + m9, MASK_32);   s12 = rrotate(bxor(s12, s1), 16);  s11 = band(s11 + s12, MASK_32); s6 = rrotate(bxor(s6, s11), 12)
	s1 = band(s1 + s6 + m0, MASK_32);   s12 = rrotate(bxor(s12, s1), 8);   s11 = band(s11 + s12, MASK_32); s6 = rrotate(bxor(s6, s11), 7)
	s2 = band(s2 + s7 + m11, MASK_32);  s13 = rrotate(bxor(s13, s2), 16);  s8 = band(s8 + s13, MASK_32);  s7 = rrotate(bxor(s7, s8), 12)
	s2 = band(s2 + s7 + m15, MASK_32);  s13 = rrotate(bxor(s13, s2), 8);   s8 = band(s8 + s13, MASK_32);  s7 = rrotate(bxor(s7, s8), 7)
	s3 = band(s3 + s4 + m8, MASK_32);   s14 = rrotate(bxor(s14, s3), 16);  s9 = band(s9 + s14, MASK_32);  s4 = rrotate(bxor(s4, s9), 12)
	s3 = band(s3 + s4 + m1, MASK_32);   s14 = rrotate(bxor(s14, s3), 8);   s9 = band(s9 + s14, MASK_32);  s4 = rrotate(bxor(s4, s9), 7)

	-- Round 3: [10,7, 12,9, 14,3, 13,15, 4,0, 11,2, 5,8, 1,6]
	s0 = band(s0 + s4 + m10, MASK_32);  s12 = rrotate(bxor(s12, s0), 16);  s8 = band(s8 + s12, MASK_32);  s4 = rrotate(bxor(s4, s8), 12)
	s0 = band(s0 + s4 + m7, MASK_32);   s12 = rrotate(bxor(s12, s0), 8);   s8 = band(s8 + s12, MASK_32);  s4 = rrotate(bxor(s4, s8), 7)
	s1 = band(s1 + s5 + m12, MASK_32);  s13 = rrotate(bxor(s13, s1), 16);  s9 = band(s9 + s13, MASK_32);  s5 = rrotate(bxor(s5, s9), 12)
	s1 = band(s1 + s5 + m9, MASK_32);   s13 = rrotate(bxor(s13, s1), 8);   s9 = band(s9 + s13, MASK_32);  s5 = rrotate(bxor(s5, s9), 7)
	s2 = band(s2 + s6 + m14, MASK_32);  s14 = rrotate(bxor(s14, s2), 16);  s10 = band(s10 + s14, MASK_32); s6 = rrotate(bxor(s6, s10), 12)
	s2 = band(s2 + s6 + m3, MASK_32);   s14 = rrotate(bxor(s14, s2), 8);   s10 = band(s10 + s14, MASK_32); s6 = rrotate(bxor(s6, s10), 7)
	s3 = band(s3 + s7 + m13, MASK_32);  s15 = rrotate(bxor(s15, s3), 16);  s11 = band(s11 + s15, MASK_32); s7 = rrotate(bxor(s7, s11), 12)
	s3 = band(s3 + s7 + m15, MASK_32);  s15 = rrotate(bxor(s15, s3), 8);   s11 = band(s11 + s15, MASK_32); s7 = rrotate(bxor(s7, s11), 7)
	s0 = band(s0 + s5 + m4, MASK_32);   s15 = rrotate(bxor(s15, s0), 16);  s10 = band(s10 + s15, MASK_32); s5 = rrotate(bxor(s5, s10), 12)
	s0 = band(s0 + s5 + m0, MASK_32);   s15 = rrotate(bxor(s15, s0), 8);   s10 = band(s10 + s15, MASK_32); s5 = rrotate(bxor(s5, s10), 7)
	s1 = band(s1 + s6 + m11, MASK_32);  s12 = rrotate(bxor(s12, s1), 16);  s11 = band(s11 + s12, MASK_32); s6 = rrotate(bxor(s6, s11), 12)
	s1 = band(s1 + s6 + m2, MASK_32);   s12 = rrotate(bxor(s12, s1), 8);   s11 = band(s11 + s12, MASK_32); s6 = rrotate(bxor(s6, s11), 7)
	s2 = band(s2 + s7 + m5, MASK_32);   s13 = rrotate(bxor(s13, s2), 16);  s8 = band(s8 + s13, MASK_32);  s7 = rrotate(bxor(s7, s8), 12)
	s2 = band(s2 + s7 + m8, MASK_32);   s13 = rrotate(bxor(s13, s2), 8);   s8 = band(s8 + s13, MASK_32);  s7 = rrotate(bxor(s7, s8), 7)
	s3 = band(s3 + s4 + m1, MASK_32);   s14 = rrotate(bxor(s14, s3), 16);  s9 = band(s9 + s14, MASK_32);  s4 = rrotate(bxor(s4, s9), 12)
	s3 = band(s3 + s4 + m6, MASK_32);   s14 = rrotate(bxor(s14, s3), 8);   s9 = band(s9 + s14, MASK_32);  s4 = rrotate(bxor(s4, s9), 7)

	-- Round 4: [12,13, 9,11, 15,10, 14,8, 7,2, 5,3, 0,1, 6,4]
	s0 = band(s0 + s4 + m12, MASK_32);  s12 = rrotate(bxor(s12, s0), 16);  s8 = band(s8 + s12, MASK_32);  s4 = rrotate(bxor(s4, s8), 12)
	s0 = band(s0 + s4 + m13, MASK_32);  s12 = rrotate(bxor(s12, s0), 8);   s8 = band(s8 + s12, MASK_32);  s4 = rrotate(bxor(s4, s8), 7)
	s1 = band(s1 + s5 + m9, MASK_32);   s13 = rrotate(bxor(s13, s1), 16);  s9 = band(s9 + s13, MASK_32);  s5 = rrotate(bxor(s5, s9), 12)
	s1 = band(s1 + s5 + m11, MASK_32);  s13 = rrotate(bxor(s13, s1), 8);   s9 = band(s9 + s13, MASK_32);  s5 = rrotate(bxor(s5, s9), 7)
	s2 = band(s2 + s6 + m15, MASK_32);  s14 = rrotate(bxor(s14, s2), 16);  s10 = band(s10 + s14, MASK_32); s6 = rrotate(bxor(s6, s10), 12)
	s2 = band(s2 + s6 + m10, MASK_32);  s14 = rrotate(bxor(s14, s2), 8);   s10 = band(s10 + s14, MASK_32); s6 = rrotate(bxor(s6, s10), 7)
	s3 = band(s3 + s7 + m14, MASK_32);  s15 = rrotate(bxor(s15, s3), 16);  s11 = band(s11 + s15, MASK_32); s7 = rrotate(bxor(s7, s11), 12)
	s3 = band(s3 + s7 + m8, MASK_32);   s15 = rrotate(bxor(s15, s3), 8);   s11 = band(s11 + s15, MASK_32); s7 = rrotate(bxor(s7, s11), 7)
	s0 = band(s0 + s5 + m7, MASK_32);   s15 = rrotate(bxor(s15, s0), 16);  s10 = band(s10 + s15, MASK_32); s5 = rrotate(bxor(s5, s10), 12)
	s0 = band(s0 + s5 + m2, MASK_32);   s15 = rrotate(bxor(s15, s0), 8);   s10 = band(s10 + s15, MASK_32); s5 = rrotate(bxor(s5, s10), 7)
	s1 = band(s1 + s6 + m5, MASK_32);   s12 = rrotate(bxor(s12, s1), 16);  s11 = band(s11 + s12, MASK_32); s6 = rrotate(bxor(s6, s11), 12)
	s1 = band(s1 + s6 + m3, MASK_32);   s12 = rrotate(bxor(s12, s1), 8);   s11 = band(s11 + s12, MASK_32); s6 = rrotate(bxor(s6, s11), 7)
	s2 = band(s2 + s7 + m0, MASK_32);   s13 = rrotate(bxor(s13, s2), 16);  s8 = band(s8 + s13, MASK_32);  s7 = rrotate(bxor(s7, s8), 12)
	s2 = band(s2 + s7 + m1, MASK_32);   s13 = rrotate(bxor(s13, s2), 8);   s8 = band(s8 + s13, MASK_32);  s7 = rrotate(bxor(s7, s8), 7)
	s3 = band(s3 + s4 + m6, MASK_32);   s14 = rrotate(bxor(s14, s3), 16);  s9 = band(s9 + s14, MASK_32);  s4 = rrotate(bxor(s4, s9), 12)
	s3 = band(s3 + s4 + m4, MASK_32);   s14 = rrotate(bxor(s14, s3), 8);   s9 = band(s9 + s14, MASK_32);  s4 = rrotate(bxor(s4, s9), 7)

	-- Round 5: [9,14, 11,5, 8,12, 15,1, 13,3, 0,10, 2,6, 4,7]
	s0 = band(s0 + s4 + m9, MASK_32);   s12 = rrotate(bxor(s12, s0), 16);  s8 = band(s8 + s12, MASK_32);  s4 = rrotate(bxor(s4, s8), 12)
	s0 = band(s0 + s4 + m14, MASK_32);  s12 = rrotate(bxor(s12, s0), 8);   s8 = band(s8 + s12, MASK_32);  s4 = rrotate(bxor(s4, s8), 7)
	s1 = band(s1 + s5 + m11, MASK_32);  s13 = rrotate(bxor(s13, s1), 16);  s9 = band(s9 + s13, MASK_32);  s5 = rrotate(bxor(s5, s9), 12)
	s1 = band(s1 + s5 + m5, MASK_32);   s13 = rrotate(bxor(s13, s1), 8);   s9 = band(s9 + s13, MASK_32);  s5 = rrotate(bxor(s5, s9), 7)
	s2 = band(s2 + s6 + m8, MASK_32);   s14 = rrotate(bxor(s14, s2), 16);  s10 = band(s10 + s14, MASK_32); s6 = rrotate(bxor(s6, s10), 12)
	s2 = band(s2 + s6 + m12, MASK_32);  s14 = rrotate(bxor(s14, s2), 8);   s10 = band(s10 + s14, MASK_32); s6 = rrotate(bxor(s6, s10), 7)
	s3 = band(s3 + s7 + m15, MASK_32);  s15 = rrotate(bxor(s15, s3), 16);  s11 = band(s11 + s15, MASK_32); s7 = rrotate(bxor(s7, s11), 12)
	s3 = band(s3 + s7 + m1, MASK_32);   s15 = rrotate(bxor(s15, s3), 8);   s11 = band(s11 + s15, MASK_32); s7 = rrotate(bxor(s7, s11), 7)
	s0 = band(s0 + s5 + m13, MASK_32);  s15 = rrotate(bxor(s15, s0), 16);  s10 = band(s10 + s15, MASK_32); s5 = rrotate(bxor(s5, s10), 12)
	s0 = band(s0 + s5 + m3, MASK_32);   s15 = rrotate(bxor(s15, s0), 8);   s10 = band(s10 + s15, MASK_32); s5 = rrotate(bxor(s5, s10), 7)
	s1 = band(s1 + s6 + m0, MASK_32);   s12 = rrotate(bxor(s12, s1), 16);  s11 = band(s11 + s12, MASK_32); s6 = rrotate(bxor(s6, s11), 12)
	s1 = band(s1 + s6 + m10, MASK_32);  s12 = rrotate(bxor(s12, s1), 8);   s11 = band(s11 + s12, MASK_32); s6 = rrotate(bxor(s6, s11), 7)
	s2 = band(s2 + s7 + m2, MASK_32);   s13 = rrotate(bxor(s13, s2), 16);  s8 = band(s8 + s13, MASK_32);  s7 = rrotate(bxor(s7, s8), 12)
	s2 = band(s2 + s7 + m6, MASK_32);   s13 = rrotate(bxor(s13, s2), 8);   s8 = band(s8 + s13, MASK_32);  s7 = rrotate(bxor(s7, s8), 7)
	s3 = band(s3 + s4 + m4, MASK_32);   s14 = rrotate(bxor(s14, s3), 16);  s9 = band(s9 + s14, MASK_32);  s4 = rrotate(bxor(s4, s9), 12)
	s3 = band(s3 + s4 + m7, MASK_32);   s14 = rrotate(bxor(s14, s3), 8);   s9 = band(s9 + s14, MASK_32);  s4 = rrotate(bxor(s4, s9), 7)

	-- Round 6: [11,15, 5,0, 1,9, 8,6, 14,10, 2,12, 3,4, 7,13]
	s0 = band(s0 + s4 + m11, MASK_32);  s12 = rrotate(bxor(s12, s0), 16);  s8 = band(s8 + s12, MASK_32);  s4 = rrotate(bxor(s4, s8), 12)
	s0 = band(s0 + s4 + m15, MASK_32);  s12 = rrotate(bxor(s12, s0), 8);   s8 = band(s8 + s12, MASK_32);  s4 = rrotate(bxor(s4, s8), 7)
	s1 = band(s1 + s5 + m5, MASK_32);   s13 = rrotate(bxor(s13, s1), 16);  s9 = band(s9 + s13, MASK_32);  s5 = rrotate(bxor(s5, s9), 12)
	s1 = band(s1 + s5 + m0, MASK_32);   s13 = rrotate(bxor(s13, s1), 8);   s9 = band(s9 + s13, MASK_32);  s5 = rrotate(bxor(s5, s9), 7)
	s2 = band(s2 + s6 + m1, MASK_32);   s14 = rrotate(bxor(s14, s2), 16);  s10 = band(s10 + s14, MASK_32); s6 = rrotate(bxor(s6, s10), 12)
	s2 = band(s2 + s6 + m9, MASK_32);   s14 = rrotate(bxor(s14, s2), 8);   s10 = band(s10 + s14, MASK_32); s6 = rrotate(bxor(s6, s10), 7)
	s3 = band(s3 + s7 + m8, MASK_32);   s15 = rrotate(bxor(s15, s3), 16);  s11 = band(s11 + s15, MASK_32); s7 = rrotate(bxor(s7, s11), 12)
	s3 = band(s3 + s7 + m6, MASK_32);   s15 = rrotate(bxor(s15, s3), 8);   s11 = band(s11 + s15, MASK_32); s7 = rrotate(bxor(s7, s11), 7)
	s0 = band(s0 + s5 + m14, MASK_32);  s15 = rrotate(bxor(s15, s0), 16);  s10 = band(s10 + s15, MASK_32); s5 = rrotate(bxor(s5, s10), 12)
	s0 = band(s0 + s5 + m10, MASK_32);  s15 = rrotate(bxor(s15, s0), 8);   s10 = band(s10 + s15, MASK_32); s5 = rrotate(bxor(s5, s10), 7)
	s1 = band(s1 + s6 + m2, MASK_32);   s12 = rrotate(bxor(s12, s1), 16);  s11 = band(s11 + s12, MASK_32); s6 = rrotate(bxor(s6, s11), 12)
	s1 = band(s1 + s6 + m12, MASK_32);  s12 = rrotate(bxor(s12, s1), 8);   s11 = band(s11 + s12, MASK_32); s6 = rrotate(bxor(s6, s11), 7)
	s2 = band(s2 + s7 + m3, MASK_32);   s13 = rrotate(bxor(s13, s2), 16);  s8 = band(s8 + s13, MASK_32);  s7 = rrotate(bxor(s7, s8), 12)
	s2 = band(s2 + s7 + m4, MASK_32);   s13 = rrotate(bxor(s13, s2), 8);   s8 = band(s8 + s13, MASK_32);  s7 = rrotate(bxor(s7, s8), 7)
	s3 = band(s3 + s4 + m7, MASK_32);   s14 = rrotate(bxor(s14, s3), 16);  s9 = band(s9 + s14, MASK_32);  s4 = rrotate(bxor(s4, s9), 12)
	s3 = band(s3 + s4 + m13, MASK_32);  s14 = rrotate(bxor(s14, s3), 8);   s9 = band(s9 + s14, MASK_32);  s4 = rrotate(bxor(s4, s9), 7)

	return bxor(s0, s8), bxor(s1, s9), bxor(s2, s10), bxor(s3, s11),
	       bxor(s4, s12), bxor(s5, s13), bxor(s6, s14), bxor(s7, s15)
end

-- Shared Engine Factory (used by BOTH Single-Core Mode and Parallel Actor Mode)
local function createEngine(
	onShareFound: (string, string, string) -> (),
	initHps: number?,
	maxBatchCap: number?,
	recordLastDigest: boolean?
)
	-- Pre-decoded 326B header words (up to 16 blocks = 1024B = 256 words; mainnet 326B uses words 1..82 = 6 blocks)
	local hdrWords = table.create(256, 0)
	local blockCount = 6
	local lastBlockLen = 6
	local isStandard326 = true

	local targetWords = buildTargetWordsBE("")
	local activeJobId = ""
	local targetChainIdx = 0
	local lastDigestHex = ""
	local keepDigestHex = (recordLastDigest == true)

	local np0, np1, np2, np3, np5 = 0, 0, 0, 0, 0
	local estSecPerHash = 1.0 / max(initHps or 25000, 100)
	local batchCap = clamp(maxBatchCap or 2048, 64, 8192)

	-- Cached block 0 constant words (bytes 24..63 = hdrWords[7..16])
	local b0_m6, b0_m7, b0_m8, b0_m9, b0_m10 = 0, 0, 0, 0, 0
	local b0_m11, b0_m12, b0_m13, b0_m14, b0_m15 = 0, 0, 0, 0, 0

	-- Cached block 1..5 words for standard 326-byte mainnet Alephium header
	local b1_m0, b1_m1, b1_m2, b1_m3, b1_m4, b1_m5, b1_m6, b1_m7, b1_m8, b1_m9, b1_m10, b1_m11, b1_m12, b1_m13, b1_m14, b1_m15 = 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0
	local b2_m0, b2_m1, b2_m2, b2_m3, b2_m4, b2_m5, b2_m6, b2_m7, b2_m8, b2_m9, b2_m10, b2_m11, b2_m12, b2_m13, b2_m14, b2_m15 = 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0
	local b3_m0, b3_m1, b3_m2, b3_m3, b3_m4, b3_m5, b3_m6, b3_m7, b3_m8, b3_m9, b3_m10, b3_m11, b3_m12, b3_m13, b3_m14, b3_m15 = 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0
	local b4_m0, b4_m1, b4_m2, b4_m3, b4_m4, b4_m5, b4_m6, b4_m7, b4_m8, b4_m9, b4_m10, b4_m11, b4_m12, b4_m13, b4_m14, b4_m15 = 0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0
	local b5_m0, b5_m1 = 0, 0

	local function prepareJob(
		jobId: string,
		blobHex: string,
		targetHex: string,
		chainIdx: number?,
		noncePrefixHex: string?
	)
		activeJobId = jobId
		targetWords = buildTargetWordsBE(targetHex)
		targetChainIdx = band(tonumber(chainIdx) or 0, 15)

		-- Parse 16-byte (or 20-byte for KAT) nonce prefix
		np0, np1, np2, np3, np5 = 0, 0, 0, 0, 0
		local preBytes = hexToBytes(noncePrefixHex or "")
		if preBytes then
			local pb = table.create(20, 0)
			local pn = min(20, #preBytes)
			for i = 1, pn do pb[i] = preBytes[i] end
			np0 = bor(bor(pb[1], lshift(pb[2], 8)), bor(lshift(pb[3], 16), lshift(pb[4], 24)))
			np1 = bor(bor(pb[5], lshift(pb[6], 8)), bor(lshift(pb[7], 16), lshift(pb[8], 24)))
			np2 = bor(bor(pb[9], lshift(pb[10], 8)), bor(lshift(pb[11], 16), lshift(pb[12], 24)))
			np3 = bor(bor(pb[13], lshift(pb[14], 8)), bor(lshift(pb[15], 16), lshift(pb[16], 24)))
			np5 = bor(bor(pb[17], lshift(pb[18], 8)), bor(lshift(pb[19], 16), lshift(pb[20], 24)))
		end

		local rawBlob = hexToBytes(blobHex)
		local blobLen = rawBlob and min(1000, #rawBlob) or 302
		local totalLen = 24 + blobLen
		local fullBytes = table.create(1024, 0)
		if rawBlob then
			for i = 1, blobLen do
				fullBytes[24 + i] = rawBlob[i]
			end
		end

		blockCount = max(1, math.ceil(totalLen / 64))
		lastBlockLen = totalLen - (blockCount - 1) * 64
		isStandard326 = (totalLen == 326)

		local totalWords = blockCount * 16
		for wi = 1, totalWords do
			local o = (wi - 1) * 4 + 1
			hdrWords[wi] = bor(
				bor(fullBytes[o], lshift(fullBytes[o + 1], 8)),
				bor(lshift(fullBytes[o + 2], 16), lshift(fullBytes[o + 3], 24))
			)
		end

		b0_m6, b0_m7, b0_m8, b0_m9, b0_m10 = hdrWords[7], hdrWords[8], hdrWords[9], hdrWords[10], hdrWords[11]
		b0_m11, b0_m12, b0_m13, b0_m14, b0_m15 = hdrWords[12], hdrWords[13], hdrWords[14], hdrWords[15], hdrWords[16]

		if isStandard326 then
			b1_m0, b1_m1, b1_m2, b1_m3, b1_m4, b1_m5, b1_m6, b1_m7 = hdrWords[17], hdrWords[18], hdrWords[19], hdrWords[20], hdrWords[21], hdrWords[22], hdrWords[23], hdrWords[24]
			b1_m8, b1_m9, b1_m10, b1_m11, b1_m12, b1_m13, b1_m14, b1_m15 = hdrWords[25], hdrWords[26], hdrWords[27], hdrWords[28], hdrWords[29], hdrWords[30], hdrWords[31], hdrWords[32]
			b2_m0, b2_m1, b2_m2, b2_m3, b2_m4, b2_m5, b2_m6, b2_m7 = hdrWords[33], hdrWords[34], hdrWords[35], hdrWords[36], hdrWords[37], hdrWords[38], hdrWords[39], hdrWords[40]
			b2_m8, b2_m9, b2_m10, b2_m11, b2_m12, b2_m13, b2_m14, b2_m15 = hdrWords[41], hdrWords[42], hdrWords[43], hdrWords[44], hdrWords[45], hdrWords[46], hdrWords[47], hdrWords[48]
			b3_m0, b3_m1, b3_m2, b3_m3, b3_m4, b3_m5, b3_m6, b3_m7 = hdrWords[49], hdrWords[50], hdrWords[51], hdrWords[52], hdrWords[53], hdrWords[54], hdrWords[55], hdrWords[56]
			b3_m8, b3_m9, b3_m10, b3_m11, b3_m12, b3_m13, b3_m14, b3_m15 = hdrWords[57], hdrWords[58], hdrWords[59], hdrWords[60], hdrWords[61], hdrWords[62], hdrWords[63], hdrWords[64]
			b4_m0, b4_m1, b4_m2, b4_m3, b4_m4, b4_m5, b4_m6, b4_m7 = hdrWords[65], hdrWords[66], hdrWords[67], hdrWords[68], hdrWords[69], hdrWords[70], hdrWords[71], hdrWords[72]
			b4_m8, b4_m9, b4_m10, b4_m11, b4_m12, b4_m13, b4_m14, b4_m15 = hdrWords[73], hdrWords[74], hdrWords[75], hdrWords[76], hdrWords[77], hdrWords[78], hdrWords[79], hdrWords[80]
			b5_m0, b5_m1 = hdrWords[81], hdrWords[82]
		end
	end

	local function hashSingleNonce(curNonce: number, nonceHi: number): (number, number, number, number, number, number, number, number)
		local m4 = band(curNonce, MASK_32)
		local m5 = band(nonceHi, MASK_32)
		if isStandard326 then
			local c0, c1, c2, c3, c4, c5, c6, c7 = blake3Compress(
				IV0, IV1, IV2, IV3, IV4, IV5, IV6, IV7,
				np0, np1, np2, np3, m4, m5, b0_m6, b0_m7, b0_m8, b0_m9, b0_m10, b0_m11, b0_m12, b0_m13, b0_m14, b0_m15,
				64, CHUNK_START
			)
			c0, c1, c2, c3, c4, c5, c6, c7 = blake3Compress(
				c0, c1, c2, c3, c4, c5, c6, c7,
				b1_m0, b1_m1, b1_m2, b1_m3, b1_m4, b1_m5, b1_m6, b1_m7, b1_m8, b1_m9, b1_m10, b1_m11, b1_m12, b1_m13, b1_m14, b1_m15,
				64, 0
			)
			c0, c1, c2, c3, c4, c5, c6, c7 = blake3Compress(
				c0, c1, c2, c3, c4, c5, c6, c7,
				b2_m0, b2_m1, b2_m2, b2_m3, b2_m4, b2_m5, b2_m6, b2_m7, b2_m8, b2_m9, b2_m10, b2_m11, b2_m12, b2_m13, b2_m14, b2_m15,
				64, 0
			)
			c0, c1, c2, c3, c4, c5, c6, c7 = blake3Compress(
				c0, c1, c2, c3, c4, c5, c6, c7,
				b3_m0, b3_m1, b3_m2, b3_m3, b3_m4, b3_m5, b3_m6, b3_m7, b3_m8, b3_m9, b3_m10, b3_m11, b3_m12, b3_m13, b3_m14, b3_m15,
				64, 0
			)
			c0, c1, c2, c3, c4, c5, c6, c7 = blake3Compress(
				c0, c1, c2, c3, c4, c5, c6, c7,
				b4_m0, b4_m1, b4_m2, b4_m3, b4_m4, b4_m5, b4_m6, b4_m7, b4_m8, b4_m9, b4_m10, b4_m11, b4_m12, b4_m13, b4_m14, b4_m15,
				64, 0
			)
			c0, c1, c2, c3, c4, c5, c6, c7 = blake3Compress(
				c0, c1, c2, c3, c4, c5, c6, c7,
				b5_m0, b5_m1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
				6, CHUNK_END + ROOT
			)
			return blake3Compress(
				IV0, IV1, IV2, IV3, IV4, IV5, IV6, IV7,
				c0, c1, c2, c3, c4, c5, c6, c7, 0, 0, 0, 0, 0, 0, 0, 0,
				32, CHUNK_START + CHUNK_END + ROOT
			)
		else
			local c0, c1, c2, c3, c4, c5, c6, c7 = IV0, IV1, IV2, IV3, IV4, IV5, IV6, IV7
			local f0 = CHUNK_START + ((blockCount == 1) and (CHUNK_END + ROOT) or 0)
			local l0 = (blockCount == 1) and lastBlockLen or 64
			c0, c1, c2, c3, c4, c5, c6, c7 = blake3Compress(
				c0, c1, c2, c3, c4, c5, c6, c7,
				np0, np1, np2, np3, m4, m5, b0_m6, b0_m7, b0_m8, b0_m9, b0_m10, b0_m11, b0_m12, b0_m13, b0_m14, b0_m15,
				l0, f0
			)
			for b = 2, blockCount do
				local w = (b - 1) * 16
				local fl = (b == blockCount) and (CHUNK_END + ROOT) or 0
				local bl = (b == blockCount) and lastBlockLen or 64
				c0, c1, c2, c3, c4, c5, c6, c7 = blake3Compress(
					c0, c1, c2, c3, c4, c5, c6, c7,
					hdrWords[w+1], hdrWords[w+2], hdrWords[w+3], hdrWords[w+4],
					hdrWords[w+5], hdrWords[w+6], hdrWords[w+7], hdrWords[w+8],
					hdrWords[w+9], hdrWords[w+10], hdrWords[w+11], hdrWords[w+12],
					hdrWords[w+13], hdrWords[w+14], hdrWords[w+15], hdrWords[w+16],
					bl, fl
				)
			end
			return blake3Compress(
				IV0, IV1, IV2, IV3, IV4, IV5, IV6, IV7,
				c0, c1, c2, c3, c4, c5, c6, c7, 0, 0, 0, 0, 0, 0, 0, 0,
				32, CHUNK_START + CHUNK_END + ROOT
			)
		end
	end

	local function runSlice(
		sliceBudgetSec: number,
		nonce: number,
		nonceEnd: number,
		nonceStride: number,
		nonceHiOpt: number?,
		stopOnBoundary: () -> boolean,
		keepAliveFn: () -> boolean,
		breakOnHit: boolean?
	): (number, number, boolean, boolean)
		local nowT = clock()
		local deadline = nowT + sliceBudgetSec
		local sliceHashes = 0
		local exhausted = false
		local hitShare = false
		local nonceHi = nonceHiOpt or np5

		while keepAliveFn() do
			if stopOnBoundary() then
				break
			end
			if nonce > nonceEnd then
				exhausted = true
				break
			end
			local remSec = deadline - nowT
			if remSec <= 0 then
				break
			end
			local safeBatch = clamp(floor((remSec * 0.92) / max(estSecPerHash, 1e-7)), 1, batchCap)
			local maxPossible = floor((nonceEnd - nonce) / nonceStride) + 1
			local nRun = min(safeBatch, maxPossible)
			local t0 = nowT

			for _ = 1, nRun do
				local curNonce = nonce
				nonce = nonce + nonceStride
				local o0, o1, o2, o3, o4, o5, o6, o7 = hashSingleNonce(curNonce, nonceHi)
				sliceHashes = sliceHashes + 1

				if keepDigestHex then
					lastDigestHex = blake3WordsToHex(o0, o1, o2, o3, o4, o5, o6, o7)
				end

				-- Chain index check: last byte of BE digest == rshift(o7, 24) in LE word o7
				if band(rshift(o7, 24), 15) == targetChainIdx then
					if hashMeetsTargetBE(o0, o1, o2, o3, o4, o5, o6, o7, targetWords) then
						local hexRes = keepDigestHex and lastDigestHex or blake3WordsToHex(o0, o1, o2, o3, o4, o5, o6, o7)
						local nonce24Hex = u32ToHexLE(np0) .. u32ToHexLE(np1) .. u32ToHexLE(np2) .. u32ToHexLE(np3) .. u32ToHexLE(curNonce) .. u32ToHexLE(nonceHi)
						onShareFound(activeJobId, nonce24Hex, hexRes)
						hitShare = true
						if breakOnHit then
							break
						end
					end
				end
			end

			nowT = clock()
			local dt = nowT - t0
			if nRun >= 8 and dt > 0 then
				estSecPerHash = (estSecPerHash * 0.72) + ((dt / nRun) * 0.28)
			end
			if (hitShare and breakOnHit) or nowT >= deadline then
				break
			end
		end

		return nonce, sliceHashes, exhausted, hitShare
	end

	return {
		prepareJob = prepareJob,
		runSlice = runSlice,
		setBatchCap = function(cap: number)
			batchCap = clamp(cap, 64, 8192)
		end,
		getSecPerHash = function(): number
			return estSecPerHash
		end,
		getLastDigestHex = function(): string
			return lastDigestHex
		end,
		getNoncePrefixWords = function(): (number, number, number, number, number)
			return np0, np1, np2, np3, np5
		end,
	}
end

-- ============================================================================
-- Mode 1: Parallel Actor Worker (invoked by run_on_actor with 4+ args)
-- ============================================================================
local _argSlotKey, _argSharedKey, _argExpectedRunId, _argCommId = ...
if type(_argSlotKey) == "string" and type(_argSharedKey) == "string" and type(_argExpectedRunId) == "number" then
	local RunService = game:GetService("RunService")
	local SharedTableRegistry = game:GetService("SharedTableRegistry")

	local workerSlotKey: string = _argSlotKey
	local expectedRunId: number = _argExpectedRunId
	local st = SharedTableRegistry:GetSharedTable(_argSharedKey)
	local commChannel = (type(get_comm_channel) == "function" and _argCommId ~= nil) and get_comm_channel(_argCommId) or nil

	local foundJob: string? = nil
	local foundNonce: string? = nil
	local foundRes: string? = nil
	local engine = createEngine(
		function(j: string, n: string, r: string)
			foundJob, foundNonce, foundRes = j, n, r
		end,
		tonumber(st.initHps) or 25000,
		tonumber(st.maxBatchSteps) or 2048,
		false
	)

	local cachedCtrlEpoch = -1
	local cachedJobEpoch = -1
	local cActive = 0
	local cActiveWorkers = 1
	local cSliceBudgetSec = 0
	local cFrameSkip = 0
	local cJobVer = 0
	local cLeaseId = 0
	local cCleanJobs = true
	local cNonceEnd = 0
	local cChunkSize = 2048
	local cJobId = ""
	local cBlob = ""
	local cTarget = ""
	local cChainIdx = 0
	local cNoncePrefix = ""

	local activeJobVer = -1
	local activeLeaseId = -1
	local activeBlob = ""
	local cachedSlotIdx = 0
	local slotStr = "0"
	local nonce = 1
	local nonceEnd = 0
	local skipLeft = 0
	local exhaustedSentLease = -1

	local localTotalHashes = 0
	local lastTelemetryFlush = clock()
	local lastBenchGen = -1
	local benchPrepared = false

	local conn: RBXScriptConnection? = nil

	local function refreshEpochs()
		local ctrlEpoch = tonumber(st.ctrlEpoch) or 0
		if ctrlEpoch ~= cachedCtrlEpoch then
			cachedCtrlEpoch = ctrlEpoch
			cActive = tonumber(st.active) or 0
			cActiveWorkers = tonumber(st.activeWorkers) or 1
			cSliceBudgetSec = tonumber(st.sliceBudgetSec) or 0
			cFrameSkip = tonumber(st.frameSkip) or 0
			engine.setBatchCap(tonumber(st.maxBatchSteps) or 2048)
		end
		local jobEpoch = tonumber(st.jobEpoch) or 0
		if jobEpoch ~= cachedJobEpoch then
			cachedJobEpoch = jobEpoch
			cJobVer = tonumber(st.jobVer) or 0
			cLeaseId = tonumber(st.leaseId) or 0
			cCleanJobs = (tonumber(st.cleanJobs) or 1) ~= 0
			cNonceEnd = tonumber(st.nonceEnd) or 0
			cChunkSize = max(64, tonumber(st.chunkSize) or 2048)
			cJobId = tostring(st.jobId or "")
			cBlob = tostring(st.blob or "")
			cTarget = tostring(st.target or "")
			cChainIdx = tonumber(st.chainIndex) or 0
			cNoncePrefix = tostring(st.noncePrefix or "")
		end
	end

	local function syncJobAndClaimNonce(): boolean
		if cJobVer ~= activeJobVer or cLeaseId ~= activeLeaseId then
			if cBlob == "" then
				return false
			end
			engine.prepareJob(cJobId, cBlob, cTarget, cChainIdx, cNoncePrefix)
			activeBlob = cBlob
			activeJobVer = cJobVer
			activeLeaseId = cLeaseId
			nonce = 1
			nonceEnd = 0
		end
		if nonce > nonceEnd then
			local claimStart = tonumber(SharedTable.increment(st, "nextNonce", cChunkSize)) or (cNonceEnd + 1)
			if claimStart > cNonceEnd then
				return false
			end
			nonce = claimStart
			nonceEnd = min(cNonceEnd, claimStart + cChunkSize - 1)
		end
		return true
	end

	local function stopOnBoundary(): boolean
		refreshEpochs()
		if cActive ~= 1 or cachedSlotIdx > cActiveWorkers then
			return true
		end
		return not syncJobAndClaimNonce()
	end

	local function keepAliveActor(): boolean
		return st.runId == expectedRunId
	end

	local function flushSlotTelemetry(now: number)
		if cachedSlotIdx > 0 then
			st["h_" .. slotStr] = localTotalHashes
			lastTelemetryFlush = now
		end
	end

	local function shutdownWorker()
		if conn then
			conn:Disconnect()
			conn = nil
		end
	end

	local function stepFrame()
		if st.runId ~= expectedRunId then
			shutdownWorker()
			return
		end

		if cachedSlotIdx == 0 then
			local slotAssign = tonumber(st[workerSlotKey]) or 0
			if slotAssign < 0 then
				shutdownWorker()
				return
			elseif slotAssign > 0 then
				cachedSlotIdx = slotAssign
				slotStr = tostring(slotAssign)
			else
				return
			end
		else
			local slotAssign = tonumber(st[workerSlotKey]) or cachedSlotIdx
			if slotAssign < 0 then
				shutdownWorker()
				return
			end
		end

		local bMode = tonumber(st.benchMode) or 0
		if bMode == 1 then
			local activeBenchW = tonumber(st.benchActiveW) or 1
			if cachedSlotIdx > activeBenchW then
				return
			end
			if not benchPrepared then
				benchPrepared = true
				engine.prepareJob("BENCH", KAT_BLOB_HEX, "00000000", 0, KAT_NONCE_PREFIX_HEX)
			end
			local bGen = tonumber(st.benchGen) or 0
			local bNonce = 0
			if bGen ~= lastBenchGen then
				lastBenchGen = bGen
			end
			local bSlice = tonumber(st.benchSliceSec) or 0.0045
			local bStart = clock()
			local _, doneHashes = engine.runSlice(bSlice, bNonce, 0x7FFFFFFF, 1, cachedSlotIdx, function() return false end, keepAliveActor, false)
			local bElapsed = max(clock() - bStart, 1e-6)
			local bsKey = "bs_" .. slotStr
			local btKey = "bt_" .. slotStr
			st[bsKey] = (tonumber(st[bsKey]) or 0) + doneHashes
			st[btKey] = (tonumber(st[btKey]) or 0) + bElapsed
			return
		end

		refreshEpochs()

		if cActive ~= 1 or cachedSlotIdx > cActiveWorkers or cSliceBudgetSec <= 0 then
			return
		end
		if skipLeft > 0 then
			skipLeft = skipLeft - 1
			return
		end
		skipLeft = cFrameSkip

		if cLeaseId <= 0 or exhaustedSentLease == cLeaseId then
			return
		end

		if cJobVer ~= activeJobVer or cLeaseId ~= activeLeaseId then
			if not syncJobAndClaimNonce() then
				exhaustedSentLease = activeLeaseId
				flushSlotTelemetry(clock())
				if commChannel then
					task.synchronize()
					commChannel:Fire("SLOT_EXHAUSTED", activeLeaseId, cachedSlotIdx)
				end
				return
			end
		end

		foundJob, foundNonce, foundRes = nil, nil, nil
		local nextNonce, sliceHashes, exhausted = engine.runSlice(
			cSliceBudgetSec,
			nonce,
			nonceEnd,
			1,
			cachedSlotIdx,
			stopOnBoundary,
			keepAliveActor,
			true
		)
		nonce = nextNonce
		if exhausted or (cJobVer == activeJobVer and cLeaseId == activeLeaseId and nonce > nonceEnd and not syncJobAndClaimNonce()) then
			exhausted = true
		end

		localTotalHashes = localTotalHashes + sliceHashes
		local nowDone = clock()
		if foundJob or exhausted or (nowDone - lastTelemetryFlush) >= 0.22 then
			flushSlotTelemetry(nowDone)
		end

		if foundJob and foundNonce and foundRes then
			SharedTable.increment(st, "hits", 1)
			if commChannel then
				task.synchronize()
				commChannel:Fire("SHARE", foundJob, foundNonce, foundRes)
			end
		end
		if exhausted then
			exhaustedSentLease = activeLeaseId
			if commChannel then
				task.synchronize()
				commChannel:Fire("SLOT_EXHAUSTED", activeLeaseId, cachedSlotIdx)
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
	return
end

-- ============================================================================
-- Mode 2: Engine API Export (loaded via loadstring(kernelSource)())
-- ============================================================================
local function benchmarkKernels(RunService: RunService, isActiveFn: () -> boolean, benchBudgetSec: number)
	local katMatchedShare = false
	local katGotNonce = ""
	local katGotHash = ""
	local katEngine = createEngine(
		function(_j: string, n24: string, hHex: string)
			katMatchedShare = true
			katGotNonce = n24
			katGotHash = hHex
		end,
		25000,
		2048,
		true
	)

	-- 1) Run Alephium mainnet block #0->0 KAT (double BLAKE3 + chainIndex + BE target)
	katEngine.prepareJob("KAT", KAT_BLOB_HEX, KAT_TARGET_HEX, 0, KAT_NONCE_PREFIX_HEX)
	local _, katDone = katEngine.runSlice(0.05, KAT_NONCE_U32, KAT_NONCE_U32, 1, nil, function() return false end, isActiveFn, false)
	local katPassed = (katDone == 1)
		and (katEngine.getLastDigestHex() == KAT_EXPECTED_HASH_HEX)
		and katMatchedShare
		and (katGotNonce == KAT_EXPECTED_NONCE24_HEX)
		and (katGotHash == KAT_EXPECTED_HASH_HEX)

	-- 2) Throughput micro-benchmark across <= benchBudgetSec
	if isActiveFn() then RunService.Heartbeat:Wait() end
	katEngine.prepareJob("BENCH", KAT_BLOB_HEX, "00000000", 0, KAT_NONCE_PREFIX_HEX)
	local probeBudget = clamp(benchBudgetSec, 0.0025, 0.008)
	local t0 = clock()
	local _, benchHashes = katEngine.runSlice(probeBudget, 0, 0x7FFFFFFF, 1, 0, function() return false end, isActiveFn, false)
	local dt = max(clock() - t0, 1e-5)
	local singleCoreHps = max(100, benchHashes / dt)
	local secPerHash = 1.0 / singleCoreHps
	local nativeLikely = (singleCoreHps >= 4000)
	local maxBatchSteps = clamp(round(singleCoreHps * 0.012), 128, 8192)

	return {
		secPerStep = secPerHash,
		secPerSalsa = 0,
		secPerPhase3 = secPerHash,
		secPerPhase4 = secPerHash,
		exactStepWeight = DEFAULT_B3_ALPH_WEIGHT,
		singleCoreHps = singleCoreHps,
		selectedKernel = "blake3alph",
		katPassed = katPassed,
		nativeLikely = nativeLikely,
		maxBatchSteps = maxBatchSteps,
		reusableBuffers = nil,
	}
end

return {
	DEFAULT_YP_TIDE_WEIGHT = DEFAULT_B3_ALPH_WEIGHT,
	DEFAULT_B3_ALPH_WEIGHT = DEFAULT_B3_ALPH_WEIGHT,
	createEngine = createEngine,
	benchmarkKernels = benchmarkKernels,
}

