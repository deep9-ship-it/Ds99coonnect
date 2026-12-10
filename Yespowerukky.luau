--!optimize 2
--!native
-- Module 1: Yespowerukky.luau (Yespower 1.0: N=2048, r=32, pers=NULL)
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
local bcreate = buffer.create
local breadu32 = buffer.readu32
local bwriteu32 = buffer.writeu32
local bcopy = buffer.copy

local INV_2E16 = 1.0 / 65536.0
local INV_2E32 = 1.0 / 4294967296.0
local TWO_32 = 4294967296.0
local MASK_15B = 0x7FF0
local MASK_16 = 0xFFFF
local MASK_32 = 0xFFFFFFFF
local S_MASK = 32767
local V_MASK = 2047
local DEFAULT_YP_UKKY_WEIGHT = 2840.8

local KAT_HEADER_HEX = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f"
local KAT_EXPECTED_HEX = "925903a9c3c9e24f710d5b46e2a5efb72b0524d00aaa75af03bae616a1e5e389"

local IV_SHA256: { number } = {
	0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
	0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
}

local K_SHA_BUF = bcreate(256)
do
	local kInit = {
		0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
		0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
		0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
		0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
		0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
		0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
		0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
		0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
	}
	for i = 1, 64 do
		bwriteu32(K_SHA_BUF, (i - 1) * 4, kInit[i])
	end
end

-- Buffer-backed SHA-256 (WBuf is 256 bytes = 64 u32 words, 0-indexed)
local function sha256CompressWordsBuf(H: { number }, WBuf: buffer)
	local kb = K_SHA_BUF
	for bo = 64, 252, 4 do
		local w15 = breadu32(WBuf, bo - 60)
		local w2 = breadu32(WBuf, bo - 8)
		local s0 = bxor(bxor(rrotate(w15, 7), rrotate(w15, 18)), rshift(w15, 3))
		local s1 = bxor(bxor(rrotate(w2, 17), rrotate(w2, 19)), rshift(w2, 10))
		bwriteu32(WBuf, bo, breadu32(WBuf, bo - 64) + s0 + breadu32(WBuf, bo - 28) + s1)
	end

	local a, b, c, d = H[1], H[2], H[3], H[4]
	local e, f, g, h = H[5], H[6], H[7], H[8]
	for bo = 0, 252, 4 do
		local S1 = bxor(bxor(rrotate(e, 6), rrotate(e, 11)), rrotate(e, 25))
		local ch = bxor(g, band(e, bxor(f, g)))
		local temp1 = h + S1 + ch + breadu32(kb, bo) + breadu32(WBuf, bo)
		local S0 = bxor(bxor(rrotate(a, 2), rrotate(a, 13)), rrotate(a, 22))
		local maj = bor(band(a, b), band(c, bor(a, b)))
		local temp2 = S0 + maj
		h, g, f = g, f, e
		e = d + temp1
		d, c, b = c, b, a
		a = temp1 + temp2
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

local function sha256CompressHdrFirst(H: { number }, hdrWords: { number }, WBuf: buffer)
	for i = 1, 16 do
		bwriteu32(WBuf, (i - 1) * 4, hdrWords[i])
	end
	sha256CompressWordsBuf(H, WBuf)
end

-- pwxform r=1 (used 31 times during smix1 r=32 initialization)
local function ypBlockmixPwxform10_r1(
	X: buffer, offB: number, S0: buffer, S1: buffer, S2: buffer, wByte: number
): (buffer, buffer, buffer, number)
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

		local s0b, s1b, xh0, xh1, q0, q1s, mhi, t, ts, c
		for roundIdx = 0, 2 do
			s0b = band(p1, MASK_15B); s1b = band(p2, MASK_15B)
			xh0 = band(p2, MASK_16); xh1 = rshift(p2, 16)
			q0 = p1 * xh0; q1s = (p1 * xh1) * INV_2E16; mhi = floor(q1s)
			t = (q0 + breadu32(S0, s0b)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = floor(ts)
			p1 = bxor((ts - c) * TWO_32, breadu32(S1, s1b))
			p2 = bxor(mhi + c + breadu32(S0, s0b + 4), breadu32(S1, s1b + 4))
			xh0 = band(p4, MASK_16); xh1 = rshift(p4, 16)
			q0 = p3 * xh0; q1s = (p3 * xh1) * INV_2E16; mhi = floor(q1s)
			t = (q0 + breadu32(S0, s0b + 8)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = floor(ts)
			p3 = bxor((ts - c) * TWO_32, breadu32(S1, s1b + 8))
			p4 = bxor(mhi + c + breadu32(S0, s0b + 12), breadu32(S1, s1b + 12))
			bwriteu32(S0, wByte, p1); bwriteu32(S0, wByte + 4, p2); local __rb = breadu32(S0, 0); bwriteu32(S0, wByte + 8, p3); bwriteu32(S0, wByte + 12, p4)

			s0b = band(p5, MASK_15B); s1b = band(p6, MASK_15B)
			xh0 = band(p6, MASK_16); xh1 = rshift(p6, 16)
			q0 = p5 * xh0; q1s = (p5 * xh1) * INV_2E16; mhi = floor(q1s)
			t = (q0 + breadu32(S0, s0b)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = floor(ts)
			p5 = bxor((ts - c) * TWO_32, breadu32(S1, s1b))
			p6 = bxor(mhi + c + breadu32(S0, s0b + 4), breadu32(S1, s1b + 4))
			xh0 = band(p8, MASK_16); xh1 = rshift(p8, 16)
			q0 = p7 * xh0; q1s = (p7 * xh1) * INV_2E16; mhi = floor(q1s)
			t = (q0 + breadu32(S0, s0b + 8)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = floor(ts)
			p7 = bxor((ts - c) * TWO_32, breadu32(S1, s1b + 8))
			p8 = bxor(mhi + c + breadu32(S0, s0b + 12), breadu32(S1, s1b + 12))
			bwriteu32(S1, wByte, p5); bwriteu32(S1, wByte + 4, p6); local __rb = breadu32(S1, 0); bwriteu32(S1, wByte + 8, p7); bwriteu32(S1, wByte + 12, p8)
			wByte = wByte + 16

			s0b = band(p9, MASK_15B); s1b = band(p10, MASK_15B)
			xh0 = band(p10, MASK_16); xh1 = rshift(p10, 16)
			q0 = p9 * xh0; q1s = (p9 * xh1) * INV_2E16; mhi = floor(q1s)
			t = (q0 + breadu32(S0, s0b)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = floor(ts)
			p9 = bxor((ts - c) * TWO_32, breadu32(S1, s1b))
			p10 = bxor(mhi + c + breadu32(S0, s0b + 4), breadu32(S1, s1b + 4))
			xh0 = band(p12, MASK_16); xh1 = rshift(p12, 16)
			q0 = p11 * xh0; q1s = (p11 * xh1) * INV_2E16; mhi = floor(q1s)
			t = (q0 + breadu32(S0, s0b + 8)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = floor(ts)
			p11 = bxor((ts - c) * TWO_32, breadu32(S1, s1b + 8))
			p12 = bxor(mhi + c + breadu32(S0, s0b + 12), breadu32(S1, s1b + 12))
			if roundIdx == 0 then
				bwriteu32(S0, wByte, p9); bwriteu32(S0, wByte + 4, p10); local __rb = breadu32(S0, 0); bwriteu32(S0, wByte + 8, p11); bwriteu32(S0, wByte + 12, p12)
			end

			s0b = band(p13, MASK_15B); s1b = band(p14, MASK_15B)
			xh0 = band(p14, MASK_16); xh1 = rshift(p14, 16)
			q0 = p13 * xh0; q1s = (p13 * xh1) * INV_2E16; mhi = floor(q1s)
			t = (q0 + breadu32(S0, s0b)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = floor(ts)
			p13 = bxor((ts - c) * TWO_32, breadu32(S1, s1b))
			p14 = bxor(mhi + c + breadu32(S0, s0b + 4), breadu32(S1, s1b + 4))
			xh0 = band(p16, MASK_16); xh1 = rshift(p16, 16)
			q0 = p15 * xh0; q1s = (p15 * xh1) * INV_2E16; mhi = floor(q1s)
			t = (q0 + breadu32(S0, s0b + 8)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = floor(ts)
			p15 = bxor((ts - c) * TWO_32, breadu32(S1, s1b + 8))
			p16 = bxor(mhi + c + breadu32(S0, s0b + 12), breadu32(S1, s1b + 12))
			if roundIdx == 0 then
				bwriteu32(S1, wByte, p13); bwriteu32(S1, wByte + 4, p14); local __rb = breadu32(S1, 0); bwriteu32(S1, wByte + 8, p15); bwriteu32(S1, wByte + 12, p16)
				wByte = wByte + 16
			end
		end

		S0, S1, S2 = S2, S0, S1
		wByte = band(wByte, S_MASK)
		if blk == 0 then
			bwriteu32(X, bo,      p1);  bwriteu32(X, bo + 4,  p2); local __rb = breadu32(X, 0)
			bwriteu32(X, bo + 8,  p3);  bwriteu32(X, bo + 12, p4); local __rb = breadu32(X, 0)
			bwriteu32(X, bo + 16, p5); local __rb = breadu32(X, 0);  bwriteu32(X, bo + 20, p6)
			bwriteu32(X, bo + 24, p7); local __rb = breadu32(X, 0);  bwriteu32(X, bo + 28, p8); local __rb = breadu32(X, 0)
			bwriteu32(X, bo + 32, p9);  bwriteu32(X, bo + 36, p10); local __rb = breadu32(X, 0)
			bwriteu32(X, bo + 40, p11); local __rb = breadu32(X, 0); bwriteu32(X, bo + 44, p12)
			bwriteu32(X, bo + 48, p13); local __rb = breadu32(X, 0); bwriteu32(X, bo + 52, p14); local __rb = breadu32(X, 0)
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

	bwriteu32(X, lastOffB,      p1  + x0);  bwriteu32(X, lastOffB + 4,  p2  + x5); local __rb = breadu32(X, 0)
	bwriteu32(X, lastOffB + 8,  p3  + x10); bwriteu32(X, lastOffB + 12, p4  + x15); local __rb = breadu32(X, 0)
	bwriteu32(X, lastOffB + 16, p5  + x4); local __rb = breadu32(X, 0);  bwriteu32(X, lastOffB + 20, p6  + x9)
	bwriteu32(X, lastOffB + 24, p7  + x14); local __rb = breadu32(X, 0); bwriteu32(X, lastOffB + 28, p8  + x3); local __rb = breadu32(X, 0)
	bwriteu32(X, lastOffB + 32, p9  + x8);  bwriteu32(X, lastOffB + 36, p10 + x13); local __rb = breadu32(X, 0)
	bwriteu32(X, lastOffB + 40, p11 + x2); local __rb = breadu32(X, 0);  bwriteu32(X, lastOffB + 44, p12 + x7)
	bwriteu32(X, lastOffB + 48, p13 + x12); local __rb = breadu32(X, 0); bwriteu32(X, lastOffB + 52, p14 + x1); local __rb = breadu32(X, 0)
	bwriteu32(X, lastOffB + 56, p15 + x6);  bwriteu32(X, lastOffB + 60, p16 + x11)
	return S0, S1, S2, wByte
end

-- Plain r=32 BlockMix (used for Phase 3 steps 0-1 and Phase 4 step 683 tail)
local function ypBlockmixPwxform10_r32_plain(
	X: buffer, S0: buffer, S1: buffer, S2: buffer, wByte: number
): (buffer, buffer, buffer, number)
	local p1  = breadu32(X, 4032);  local p2  = breadu32(X, 4036)
	local p3  = breadu32(X, 4040);  local p4  = breadu32(X, 4044)
	local p5  = breadu32(X, 4048);  local p6  = breadu32(X, 4052)
	local p7  = breadu32(X, 4056);  local p8  = breadu32(X, 4060)
	local p9  = breadu32(X, 4064);  local p10 = breadu32(X, 4068)
	local p11 = breadu32(X, 4072); local p12 = breadu32(X, 4076)
	local p13 = breadu32(X, 4080); local p14 = breadu32(X, 4084)
	local p15 = breadu32(X, 4088); local p16 = breadu32(X, 4092)

	for blk = 0, 63 do
		local bo = blk * 64
		p1  = bxor(p1,  breadu32(X, bo));      p2  = bxor(p2,  breadu32(X, bo + 4))
		p3  = bxor(p3,  breadu32(X, bo + 8));  p4  = bxor(p4,  breadu32(X, bo + 12))
		p5  = bxor(p5,  breadu32(X, bo + 16)); p6  = bxor(p6,  breadu32(X, bo + 20))
		p7  = bxor(p7,  breadu32(X, bo + 24)); p8  = bxor(p8,  breadu32(X, bo + 28))
		p9  = bxor(p9,  breadu32(X, bo + 32)); p10 = bxor(p10, breadu32(X, bo + 36))
		p11 = bxor(p11, breadu32(X, bo + 40)); p12 = bxor(p12, breadu32(X, bo + 44))
		p13 = bxor(p13, breadu32(X, bo + 48)); p14 = bxor(p14, breadu32(X, bo + 52))
		p15 = bxor(p15, breadu32(X, bo + 56)); p16 = bxor(p16, breadu32(X, bo + 60))

		local s0b, s1b, xh0, xh1, q0, q1s, mhi, t, ts, c
		s0b = band(p1, MASK_15B); s1b = band(p2, MASK_15B)
		xh0 = band(p2, MASK_16); xh1 = rshift(p2, 16)
		q0 = p1 * xh0; q1s = (p1 * xh1) * INV_2E16; mhi = floor(q1s)
		t = (q0 + breadu32(S0, s0b)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = floor(ts)
		p1 = bxor((ts - c) * TWO_32, breadu32(S1, s1b))
		p2 = bxor(mhi + c + breadu32(S0, s0b + 4), breadu32(S1, s1b + 4))
		xh0 = band(p4, MASK_16); xh1 = rshift(p4, 16)
		q0 = p3 * xh0; q1s = (p3 * xh1) * INV_2E16; mhi = floor(q1s)
		t = (q0 + breadu32(S0, s0b + 8)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = floor(ts)
		p3 = bxor((ts - c) * TWO_32, breadu32(S1, s1b + 8))
		p4 = bxor(mhi + c + breadu32(S0, s0b + 12), breadu32(S1, s1b + 12))
		bwriteu32(S0, wByte, p1); bwriteu32(S0, wByte + 4, p2); local __rb = breadu32(S0, 0); bwriteu32(S0, wByte + 8, p3); bwriteu32(S0, wByte + 12, p4)

		s0b = band(p5, MASK_15B); s1b = band(p6, MASK_15B)
		xh0 = band(p6, MASK_16); xh1 = rshift(p6, 16)
		q0 = p5 * xh0; q1s = (p5 * xh1) * INV_2E16; mhi = floor(q1s)
		t = (q0 + breadu32(S0, s0b)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = floor(ts)
		p5 = bxor((ts - c) * TWO_32, breadu32(S1, s1b))
		p6 = bxor(mhi + c + breadu32(S0, s0b + 4), breadu32(S1, s1b + 4))
		xh0 = band(p8, MASK_16); xh1 = rshift(p8, 16)
		q0 = p7 * xh0; q1s = (p7 * xh1) * INV_2E16; mhi = floor(q1s)
		t = (q0 + breadu32(S0, s0b + 8)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = floor(ts)
		p7 = bxor((ts - c) * TWO_32, breadu32(S1, s1b + 8))
		p8 = bxor(mhi + c + breadu32(S0, s0b + 12), breadu32(S1, s1b + 12))
		bwriteu32(S1, wByte, p5); bwriteu32(S1, wByte + 4, p6); local __rb = breadu32(S1, 0); bwriteu32(S1, wByte + 8, p7); bwriteu32(S1, wByte + 12, p8)

		s0b = band(p9, MASK_15B); s1b = band(p10, MASK_15B)
		xh0 = band(p10, MASK_16); xh1 = rshift(p10, 16)
		q0 = p9 * xh0; q1s = (p9 * xh1) * INV_2E16; mhi = floor(q1s)
		t = (q0 + breadu32(S0, s0b)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = floor(ts)
		p9 = bxor((ts - c) * TWO_32, breadu32(S1, s1b))
		p10 = bxor(mhi + c + breadu32(S0, s0b + 4), breadu32(S1, s1b + 4))
		xh0 = band(p12, MASK_16); xh1 = rshift(p12, 16)
		q0 = p11 * xh0; q1s = (p11 * xh1) * INV_2E16; mhi = floor(q1s)
		t = (q0 + breadu32(S0, s0b + 8)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = floor(ts)
		p11 = bxor((ts - c) * TWO_32, breadu32(S1, s1b + 8))
		p12 = bxor(mhi + c + breadu32(S0, s0b + 12), breadu32(S1, s1b + 12))
		local w16 = wByte + 16
		bwriteu32(S0, w16, p9); bwriteu32(S0, w16 + 4, p10); local __rb = breadu32(S0, 0); bwriteu32(S0, w16 + 8, p11); bwriteu32(S0, w16 + 12, p12)

		s0b = band(p13, MASK_15B); s1b = band(p14, MASK_15B)
		xh0 = band(p14, MASK_16); xh1 = rshift(p14, 16)
		q0 = p13 * xh0; q1s = (p13 * xh1) * INV_2E16; mhi = floor(q1s)
		t = (q0 + breadu32(S0, s0b)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = floor(ts)
		p13 = bxor((ts - c) * TWO_32, breadu32(S1, s1b))
		p14 = bxor(mhi + c + breadu32(S0, s0b + 4), breadu32(S1, s1b + 4))
		xh0 = band(p16, MASK_16); xh1 = rshift(p16, 16)
		q0 = p15 * xh0; q1s = (p15 * xh1) * INV_2E16; mhi = floor(q1s)
		t = (q0 + breadu32(S0, s0b + 8)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = floor(ts)
		p15 = bxor((ts - c) * TWO_32, breadu32(S1, s1b + 8))
		p16 = bxor(mhi + c + breadu32(S0, s0b + 12), breadu32(S1, s1b + 12))
		bwriteu32(S1, w16, p13); bwriteu32(S1, w16 + 4, p14); local __rb = breadu32(S1, 0); bwriteu32(S1, w16 + 8, p15); bwriteu32(S1, w16 + 12, p16)

		local wR = wByte + 32
		for _ = 1, 2 do
			s0b = band(p1, MASK_15B); s1b = band(p2, MASK_15B)
			xh0 = band(p2, MASK_16); xh1 = rshift(p2, 16)
			q0 = p1 * xh0; q1s = (p1 * xh1) * INV_2E16; mhi = floor(q1s)
			t = (q0 + breadu32(S0, s0b)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = floor(ts)
			p1 = bxor((ts - c) * TWO_32, breadu32(S1, s1b))
			p2 = bxor(mhi + c + breadu32(S0, s0b + 4), breadu32(S1, s1b + 4))
			xh0 = band(p4, MASK_16); xh1 = rshift(p4, 16)
			q0 = p3 * xh0; q1s = (p3 * xh1) * INV_2E16; mhi = floor(q1s)
			t = (q0 + breadu32(S0, s0b + 8)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = floor(ts)
			p3 = bxor((ts - c) * TWO_32, breadu32(S1, s1b + 8))
			p4 = bxor(mhi + c + breadu32(S0, s0b + 12), breadu32(S1, s1b + 12))
			bwriteu32(S0, wR, p1); bwriteu32(S0, wR + 4, p2); local __rb = breadu32(S0, 0); bwriteu32(S0, wR + 8, p3); bwriteu32(S0, wR + 12, p4)

			s0b = band(p5, MASK_15B); s1b = band(p6, MASK_15B)
			xh0 = band(p6, MASK_16); xh1 = rshift(p6, 16)
			q0 = p5 * xh0; q1s = (p5 * xh1) * INV_2E16; mhi = floor(q1s)
			t = (q0 + breadu32(S0, s0b)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = floor(ts)
			p5 = bxor((ts - c) * TWO_32, breadu32(S1, s1b))
			p6 = bxor(mhi + c + breadu32(S0, s0b + 4), breadu32(S1, s1b + 4))
			xh0 = band(p8, MASK_16); xh1 = rshift(p8, 16)
			q0 = p7 * xh0; q1s = (p7 * xh1) * INV_2E16; mhi = floor(q1s)
			t = (q0 + breadu32(S0, s0b + 8)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = floor(ts)
			p7 = bxor((ts - c) * TWO_32, breadu32(S1, s1b + 8))
			p8 = bxor(mhi + c + breadu32(S0, s0b + 12), breadu32(S1, s1b + 12))
			bwriteu32(S1, wR, p5); bwriteu32(S1, wR + 4, p6); local __rb = breadu32(S1, 0); bwriteu32(S1, wR + 8, p7); bwriteu32(S1, wR + 12, p8)
			wR = wR + 16

			s0b = band(p9, MASK_15B); s1b = band(p10, MASK_15B)
			xh0 = band(p10, MASK_16); xh1 = rshift(p10, 16)
			q0 = p9 * xh0; q1s = (p9 * xh1) * INV_2E16; mhi = floor(q1s)
			t = (q0 + breadu32(S0, s0b)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = floor(ts)
			p9 = bxor((ts - c) * TWO_32, breadu32(S1, s1b))
			p10 = bxor(mhi + c + breadu32(S0, s0b + 4), breadu32(S1, s1b + 4))
			xh0 = band(p12, MASK_16); xh1 = rshift(p12, 16)
			q0 = p11 * xh0; q1s = (p11 * xh1) * INV_2E16; mhi = floor(q1s)
			t = (q0 + breadu32(S0, s0b + 8)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = floor(ts)
			p11 = bxor((ts - c) * TWO_32, breadu32(S1, s1b + 8))
			p12 = bxor(mhi + c + breadu32(S0, s0b + 12), breadu32(S1, s1b + 12))

			s0b = band(p13, MASK_15B); s1b = band(p14, MASK_15B)
			xh0 = band(p14, MASK_16); xh1 = rshift(p14, 16)
			q0 = p13 * xh0; q1s = (p13 * xh1) * INV_2E16; mhi = floor(q1s)
			t = (q0 + breadu32(S0, s0b)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = floor(ts)
			p13 = bxor((ts - c) * TWO_32, breadu32(S1, s1b))
			p14 = bxor(mhi + c + breadu32(S0, s0b + 4), breadu32(S1, s1b + 4))
			xh0 = band(p16, MASK_16); xh1 = rshift(p16, 16)
			q0 = p15 * xh0; q1s = (p15 * xh1) * INV_2E16; mhi = floor(q1s)
			t = (q0 + breadu32(S0, s0b + 8)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = floor(ts)
			p15 = bxor((ts - c) * TWO_32, breadu32(S1, s1b + 8))
			p16 = bxor(mhi + c + breadu32(S0, s0b + 12), breadu32(S1, s1b + 12))
		end

		S0, S1, S2 = S2, S0, S1
		wByte = band(wByte + 64, S_MASK)
		if blk < 63 then
			bwriteu32(X, bo,      p1);  bwriteu32(X, bo + 4,  p2); local __rb = breadu32(X, 0)
			bwriteu32(X, bo + 8,  p3);  bwriteu32(X, bo + 12, p4); local __rb = breadu32(X, 0)
			bwriteu32(X, bo + 16, p5); local __rb = breadu32(X, 0);  bwriteu32(X, bo + 20, p6)
			bwriteu32(X, bo + 24, p7); local __rb = breadu32(X, 0);  bwriteu32(X, bo + 28, p8); local __rb = breadu32(X, 0)
			bwriteu32(X, bo + 32, p9);  bwriteu32(X, bo + 36, p10); local __rb = breadu32(X, 0)
			bwriteu32(X, bo + 40, p11); local __rb = breadu32(X, 0); bwriteu32(X, bo + 44, p12)
			bwriteu32(X, bo + 48, p13); local __rb = breadu32(X, 0); bwriteu32(X, bo + 52, p14); local __rb = breadu32(X, 0)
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

	bwriteu32(X, 4032,  p1  + x0);  bwriteu32(X, 4036,  p2  + x5); local __rb = breadu32(X, 0)
	bwriteu32(X, 4040,  p3  + x10); bwriteu32(X, 4044,  p4  + x15); local __rb = breadu32(X, 0)
	bwriteu32(X, 4048,  p5  + x4); local __rb = breadu32(X, 0);  bwriteu32(X, 4052,  p6  + x9)
	bwriteu32(X, 4056,  p7  + x14); local __rb = breadu32(X, 0); bwriteu32(X, 4060,  p8  + x3); local __rb = breadu32(X, 0)
	bwriteu32(X, 4064,  p9  + x8);  bwriteu32(X, 4068,  p10 + x13); local __rb = breadu32(X, 0)
	bwriteu32(X, 4072, p11 + x2); local __rb = breadu32(X, 0);  bwriteu32(X, 4076, p12 + x7)
	bwriteu32(X, 4080, p13 + x12); local __rb = breadu32(X, 0); bwriteu32(X, 4084, p14 + x1); local __rb = breadu32(X, 0)
	bwriteu32(X, 4088, p15 + x6);  bwriteu32(X, 4092, p16 + x11)
	return S0, S1, S2, wByte
end

-- Phase 2 runner (zero redundant band calls)
local function runPhase2Slice(
	S0: buffer, S1: buffer, S2: buffer, X1: buffer,
	ypStep: number, stepEnd: number, pow2: number, mask: number
): (number, number)
	local curStep = ypStep
	while curStep <= stepEnd do
		while (pow2 * 2) <= curStep do
			pow2 = pow2 * 2
			mask = pow2 - 1
		end
		local segEnd = (curStep < 2) and curStep or min(stepEnd, pow2 * 2 - 1)
		for step = curStep, segEnd do
			local dstS = (step < 256) and S0 or ((step < 512) and S1 or S2)
			bcopy(dstS, band(step, 255) * 128, X1, 0, 128)
			if step > 1 then
				local j = band(breadu32(X1, 64), mask) + (step - pow2)
				local srcS = (j < 256) and S0 or ((j < 512) and S1 or S2)
				local jb = band(j, 255) * 128
				for m = 0, 64, 64 do
					local sOff = jb + m
					bwriteu32(X1, m,      bxor(breadu32(X1, m),      breadu32(srcS, sOff)))
					bwriteu32(X1, m + 4,  bxor(breadu32(X1, m + 4),  breadu32(srcS, sOff + 4))); local __rb = breadu32(X1, 0)
					bwriteu32(X1, m + 8,  bxor(breadu32(X1, m + 8),  breadu32(srcS, sOff + 8)))
					bwriteu32(X1, m + 12, bxor(breadu32(X1, m + 12), breadu32(srcS, sOff + 12))); local __rb = breadu32(X1, 0)
					bwriteu32(X1, m + 16, bxor(breadu32(X1, m + 16), breadu32(srcS, sOff + 16))); local __rb = breadu32(X1, 0)
					bwriteu32(X1, m + 20, bxor(breadu32(X1, m + 20), breadu32(srcS, sOff + 20)))
					bwriteu32(X1, m + 24, bxor(breadu32(X1, m + 24), breadu32(srcS, sOff + 24))); local __rb = breadu32(X1, 0)
					bwriteu32(X1, m + 28, bxor(breadu32(X1, m + 28), breadu32(srcS, sOff + 28))); local __rb = breadu32(X1, 0)
					bwriteu32(X1, m + 32, bxor(breadu32(X1, m + 32), breadu32(srcS, sOff + 32)))
					bwriteu32(X1, m + 36, bxor(breadu32(X1, m + 36), breadu32(srcS, sOff + 36))); local __rb = breadu32(X1, 0)
					bwriteu32(X1, m + 40, bxor(breadu32(X1, m + 40), breadu32(srcS, sOff + 40))); local __rb = breadu32(X1, 0)
					bwriteu32(X1, m + 44, bxor(breadu32(X1, m + 44), breadu32(srcS, sOff + 44)))
					bwriteu32(X1, m + 48, bxor(breadu32(X1, m + 48), breadu32(srcS, sOff + 48))); local __rb = breadu32(X1, 0)
					bwriteu32(X1, m + 52, bxor(breadu32(X1, m + 52), breadu32(srcS, sOff + 52))); local __rb = breadu32(X1, 0)
					bwriteu32(X1, m + 56, bxor(breadu32(X1, m + 56), breadu32(srcS, sOff + 56)))
					bwriteu32(X1, m + 60, bxor(breadu32(X1, m + 60), breadu32(srcS, sOff + 60)))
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

				bwriteu32(X1, bo,      t1);  bwriteu32(X1, bo + 4,  t2); local __rb = breadu32(X1, 0)
				bwriteu32(X1, bo + 8,  t3);  bwriteu32(X1, bo + 12, t4); local __rb = breadu32(X1, 0)
				bwriteu32(X1, bo + 16, t5); local __rb = breadu32(X1, 0);  bwriteu32(X1, bo + 20, t6)
				bwriteu32(X1, bo + 24, t7); local __rb = breadu32(X1, 0);  bwriteu32(X1, bo + 28, t8); local __rb = breadu32(X1, 0)
				bwriteu32(X1, bo + 32, t9);  bwriteu32(X1, bo + 36, t10); local __rb = breadu32(X1, 0)
				bwriteu32(X1, bo + 40, t11); local __rb = breadu32(X1, 0); bwriteu32(X1, bo + 44, t12)
				bwriteu32(X1, bo + 48, t13); local __rb = breadu32(X1, 0); bwriteu32(X1, bo + 52, t14); local __rb = breadu32(X1, 0)
				bwriteu32(X1, bo + 56, t15); bwriteu32(X1, bo + 60, t16)
			end
		end
		curStep = segEnd + 1
	end
	return pow2, mask
end

-- Phase 3 Fused X^V + Inlined BlockMix (Kernel A: Looped Rounds 1-2)
local function runPhase3SliceLoop(
	V: buffer, X: buffer, S0: buffer, S1: buffer, S2: buffer,
	ypStep: number, stepEnd: number, pow2: number, mask: number, wByte: number
): (number, number, buffer, buffer, buffer, number)
	local curStep = ypStep
	while curStep <= stepEnd and curStep < 2 do
		bcopy(V, curStep * 4096, X, 0, 4096)
		S0, S1, S2, wByte = ypBlockmixPwxform10_r32_plain(X, S0, S1, S2, wByte)
		curStep = curStep + 1
	end
	if curStep > stepEnd then
		return pow2, mask, S0, S1, S2, wByte
	end

	local p1  = breadu32(X, 4032);  local p2  = breadu32(X, 4036)
	local p3  = breadu32(X, 4040);  local p4  = breadu32(X, 4044)
	local p5  = breadu32(X, 4048);  local p6  = breadu32(X, 4052)
	local p7  = breadu32(X, 4056);  local p8  = breadu32(X, 4060)
	local p9  = breadu32(X, 4064);  local p10 = breadu32(X, 4068)
	local p11 = breadu32(X, 4072); local p12 = breadu32(X, 4076)
	local p13 = breadu32(X, 4080); local p14 = breadu32(X, 4084)
	local p15 = breadu32(X, 4088); local p16 = breadu32(X, 4092)

	while curStep <= stepEnd do
		while (pow2 * 2) <= curStep do
			pow2 = pow2 * 2
			mask = pow2 - 1
		end
		local segEnd = min(stepEnd, pow2 * 2 - 1)
		for step = curStep, segEnd do
			bcopy(V, step * 4096, X, 0, 4096)
			local jbase = (band(p1, mask) + (step - pow2)) * 4096
			local vEnd = jbase + 4032
			p1  = bxor(p1,  breadu32(V, vEnd));      p2  = bxor(p2,  breadu32(V, vEnd + 4))
			p3  = bxor(p3,  breadu32(V, vEnd + 8));  p4  = bxor(p4,  breadu32(V, vEnd + 12))
			p5  = bxor(p5,  breadu32(V, vEnd + 16)); p6  = bxor(p6,  breadu32(V, vEnd + 20))
			p7  = bxor(p7,  breadu32(V, vEnd + 24)); p8  = bxor(p8,  breadu32(V, vEnd + 28))
			p9  = bxor(p9,  breadu32(V, vEnd + 32)); p10 = bxor(p10, breadu32(V, vEnd + 36))
			p11 = bxor(p11, breadu32(V, vEnd + 40)); p12 = bxor(p12, breadu32(V, vEnd + 44))
			p13 = bxor(p13, breadu32(V, vEnd + 48)); p14 = bxor(p14, breadu32(V, vEnd + 52))
			p15 = bxor(p15, breadu32(V, vEnd + 56)); p16 = bxor(p16, breadu32(V, vEnd + 60))

			for blk = 0, 63 do
				local bo = blk * 64
				local vo = jbase + bo
				p1  = bxor(p1,  bxor(breadu32(X, bo),      breadu32(V, vo)))
				p2  = bxor(p2,  bxor(breadu32(X, bo + 4),  breadu32(V, vo + 4)))
				p3  = bxor(p3,  bxor(breadu32(X, bo + 8),  breadu32(V, vo + 8)))
				p4  = bxor(p4,  bxor(breadu32(X, bo + 12), breadu32(V, vo + 12)))
				p5  = bxor(p5,  bxor(breadu32(X, bo + 16), breadu32(V, vo + 16)))
				p6  = bxor(p6,  bxor(breadu32(X, bo + 20), breadu32(V, vo + 20)))
				p7  = bxor(p7,  bxor(breadu32(X, bo + 24), breadu32(V, vo + 24)))
				p8  = bxor(p8,  bxor(breadu32(X, bo + 28), breadu32(V, vo + 28)))
				p9  = bxor(p9,  bxor(breadu32(X, bo + 32), breadu32(V, vo + 32)))
				p10 = bxor(p10, bxor(breadu32(X, bo + 36), breadu32(V, vo + 36)))
				p11 = bxor(p11, bxor(breadu32(X, bo + 40), breadu32(V, vo + 40)))
				p12 = bxor(p12, bxor(breadu32(X, bo + 44), breadu32(V, vo + 44)))
				p13 = bxor(p13, bxor(breadu32(X, bo + 48), breadu32(V, vo + 48)))
				p14 = bxor(p14, bxor(breadu32(X, bo + 52), breadu32(V, vo + 52)))
				p15 = bxor(p15, bxor(breadu32(X, bo + 56), breadu32(V, vo + 56)))
				p16 = bxor(p16, bxor(breadu32(X, bo + 60), breadu32(V, vo + 60)))

				local s0b, s1b, xh0, xh1, q0, q1s, mhi, t, ts, c

				s0b = band(p1, MASK_15B); s1b = band(p2, MASK_15B)
				xh0 = band(p2, MASK_16); xh1 = rshift(p2, 16)
				q0 = p1 * xh0; q1s = (p1 * xh1) * INV_2E16; mhi = floor(q1s)
				t = (q0 + breadu32(S0, s0b)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = floor(ts)
				p1 = bxor((ts - c) * TWO_32, breadu32(S1, s1b))
				p2 = bxor(mhi + c + breadu32(S0, s0b + 4), breadu32(S1, s1b + 4))
				xh0 = band(p4, MASK_16); xh1 = rshift(p4, 16)
				q0 = p3 * xh0; q1s = (p3 * xh1) * INV_2E16; mhi = floor(q1s)
				t = (q0 + breadu32(S0, s0b + 8)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = floor(ts)
				p3 = bxor((ts - c) * TWO_32, breadu32(S1, s1b + 8))
				p4 = bxor(mhi + c + breadu32(S0, s0b + 12), breadu32(S1, s1b + 12))
				bwriteu32(S0, wByte, p1); bwriteu32(S0, wByte + 4, p2); local __rb = breadu32(S0, 0); bwriteu32(S0, wByte + 8, p3); bwriteu32(S0, wByte + 12, p4)

				s0b = band(p5, MASK_15B); s1b = band(p6, MASK_15B)
				xh0 = band(p6, MASK_16); xh1 = rshift(p6, 16)
				q0 = p5 * xh0; q1s = (p5 * xh1) * INV_2E16; mhi = floor(q1s)
				t = (q0 + breadu32(S0, s0b)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = floor(ts)
				p5 = bxor((ts - c) * TWO_32, breadu32(S1, s1b))
				p6 = bxor(mhi + c + breadu32(S0, s0b + 4), breadu32(S1, s1b + 4))
				xh0 = band(p8, MASK_16); xh1 = rshift(p8, 16)
				q0 = p7 * xh0; q1s = (p7 * xh1) * INV_2E16; mhi = floor(q1s)
				t = (q0 + breadu32(S0, s0b + 8)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = floor(ts)
				p7 = bxor((ts - c) * TWO_32, breadu32(S1, s1b + 8))
				p8 = bxor(mhi + c + breadu32(S0, s0b + 12), breadu32(S1, s1b + 12))
				bwriteu32(S1, wByte, p5); bwriteu32(S1, wByte + 4, p6); local __rb = breadu32(S1, 0); bwriteu32(S1, wByte + 8, p7); bwriteu32(S1, wByte + 12, p8)

				s0b = band(p9, MASK_15B); s1b = band(p10, MASK_15B)
				xh0 = band(p10, MASK_16); xh1 = rshift(p10, 16)
				q0 = p9 * xh0; q1s = (p9 * xh1) * INV_2E16; mhi = floor(q1s)
				t = (q0 + breadu32(S0, s0b)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = floor(ts)
				p9 = bxor((ts - c) * TWO_32, breadu32(S1, s1b))
				p10 = bxor(mhi + c + breadu32(S0, s0b + 4), breadu32(S1, s1b + 4))
				xh0 = band(p12, MASK_16); xh1 = rshift(p12, 16)
				q0 = p11 * xh0; q1s = (p11 * xh1) * INV_2E16; mhi = floor(q1s)
				t = (q0 + breadu32(S0, s0b + 8)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = floor(ts)
				p11 = bxor((ts - c) * TWO_32, breadu32(S1, s1b + 8))
				p12 = bxor(mhi + c + breadu32(S0, s0b + 12), breadu32(S1, s1b + 12))
				local w16 = wByte + 16
				bwriteu32(S0, w16, p9); bwriteu32(S0, w16 + 4, p10); local __rb = breadu32(S0, 0); bwriteu32(S0, w16 + 8, p11); bwriteu32(S0, w16 + 12, p12)

				s0b = band(p13, MASK_15B); s1b = band(p14, MASK_15B)
				xh0 = band(p14, MASK_16); xh1 = rshift(p14, 16)
				q0 = p13 * xh0; q1s = (p13 * xh1) * INV_2E16; mhi = floor(q1s)
				t = (q0 + breadu32(S0, s0b)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = floor(ts)
				p13 = bxor((ts - c) * TWO_32, breadu32(S1, s1b))
				p14 = bxor(mhi + c + breadu32(S0, s0b + 4), breadu32(S1, s1b + 4))
				xh0 = band(p16, MASK_16); xh1 = rshift(p16, 16)
				q0 = p15 * xh0; q1s = (p15 * xh1) * INV_2E16; mhi = floor(q1s)
				t = (q0 + breadu32(S0, s0b + 8)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = floor(ts)
				p15 = bxor((ts - c) * TWO_32, breadu32(S1, s1b + 8))
				p16 = bxor(mhi + c + breadu32(S0, s0b + 12), breadu32(S1, s1b + 12))
				bwriteu32(S1, w16, p13); bwriteu32(S1, w16 + 4, p14); local __rb = breadu32(S1, 0); bwriteu32(S1, w16 + 8, p15); bwriteu32(S1, w16 + 12, p16)

				local wR = wByte + 32
				for _ = 1, 2 do
					s0b = band(p1, MASK_15B); s1b = band(p2, MASK_15B)
					xh0 = band(p2, MASK_16); xh1 = rshift(p2, 16)
					q0 = p1 * xh0; q1s = (p1 * xh1) * INV_2E16; mhi = floor(q1s)
					t = (q0 + breadu32(S0, s0b)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = floor(ts)
					p1 = bxor((ts - c) * TWO_32, breadu32(S1, s1b))
					p2 = bxor(mhi + c + breadu32(S0, s0b + 4), breadu32(S1, s1b + 4))
					xh0 = band(p4, MASK_16); xh1 = rshift(p4, 16)
					q0 = p3 * xh0; q1s = (p3 * xh1) * INV_2E16; mhi = floor(q1s)
					t = (q0 + breadu32(S0, s0b + 8)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = floor(ts)
					p3 = bxor((ts - c) * TWO_32, breadu32(S1, s1b + 8))
					p4 = bxor(mhi + c + breadu32(S0, s0b + 12), breadu32(S1, s1b + 12))
					bwriteu32(S0, wR, p1); bwriteu32(S0, wR + 4, p2); local __rb = breadu32(S0, 0); bwriteu32(S0, wR + 8, p3); bwriteu32(S0, wR + 12, p4)

					s0b = band(p5, MASK_15B); s1b = band(p6, MASK_15B)
					xh0 = band(p6, MASK_16); xh1 = rshift(p6, 16)
					q0 = p5 * xh0; q1s = (p5 * xh1) * INV_2E16; mhi = floor(q1s)
					t = (q0 + breadu32(S0, s0b)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = floor(ts)
					p5 = bxor((ts - c) * TWO_32, breadu32(S1, s1b))
					p6 = bxor(mhi + c + breadu32(S0, s0b + 4), breadu32(S1, s1b + 4))
					xh0 = band(p8, MASK_16); xh1 = rshift(p8, 16)
					q0 = p7 * xh0; q1s = (p7 * xh1) * INV_2E16; mhi = floor(q1s)
					t = (q0 + breadu32(S0, s0b + 8)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = floor(ts)
					p7 = bxor((ts - c) * TWO_32, breadu32(S1, s1b + 8))
					p8 = bxor(mhi + c + breadu32(S0, s0b + 12), breadu32(S1, s1b + 12))
					bwriteu32(S1, wR, p5); bwriteu32(S1, wR + 4, p6); local __rb = breadu32(S1, 0); bwriteu32(S1, wR + 8, p7); bwriteu32(S1, wR + 12, p8)
					wR = wR + 16

					s0b = band(p9, MASK_15B); s1b = band(p10, MASK_15B)
					xh0 = band(p10, MASK_16); xh1 = rshift(p10, 16)
					q0 = p9 * xh0; q1s = (p9 * xh1) * INV_2E16; mhi = floor(q1s)
					t = (q0 + breadu32(S0, s0b)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = floor(ts)
					p9 = bxor((ts - c) * TWO_32, breadu32(S1, s1b))
					p10 = bxor(mhi + c + breadu32(S0, s0b + 4), breadu32(S1, s1b + 4))
					xh0 = band(p12, MASK_16); xh1 = rshift(p12, 16)
					q0 = p11 * xh0; q1s = (p11 * xh1) * INV_2E16; mhi = floor(q1s)
					t = (q0 + breadu32(S0, s0b + 8)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = floor(ts)
					p11 = bxor((ts - c) * TWO_32, breadu32(S1, s1b + 8))
					p12 = bxor(mhi + c + breadu32(S0, s0b + 12), breadu32(S1, s1b + 12))

					s0b = band(p13, MASK_15B); s1b = band(p14, MASK_15B)
					xh0 = band(p14, MASK_16); xh1 = rshift(p14, 16)
					q0 = p13 * xh0; q1s = (p13 * xh1) * INV_2E16; mhi = floor(q1s)
					t = (q0 + breadu32(S0, s0b)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = floor(ts)
					p13 = bxor((ts - c) * TWO_32, breadu32(S1, s1b))
					p14 = bxor(mhi + c + breadu32(S0, s0b + 4), breadu32(S1, s1b + 4))
					xh0 = band(p16, MASK_16); xh1 = rshift(p16, 16)
					q0 = p15 * xh0; q1s = (p15 * xh1) * INV_2E16; mhi = floor(q1s)
					t = (q0 + breadu32(S0, s0b + 8)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = floor(ts)
					p15 = bxor((ts - c) * TWO_32, breadu32(S1, s1b + 8))
					p16 = bxor(mhi + c + breadu32(S0, s0b + 12), breadu32(S1, s1b + 12))
				end

				S0, S1, S2 = S2, S0, S1
				wByte = band(wByte + 64, S_MASK)
				if blk < 63 then
					bwriteu32(X, bo,      p1);  bwriteu32(X, bo + 4,  p2); local __rb = breadu32(X, 0)
					bwriteu32(X, bo + 8,  p3);  bwriteu32(X, bo + 12, p4); local __rb = breadu32(X, 0)
					bwriteu32(X, bo + 16, p5); local __rb = breadu32(X, 0);  bwriteu32(X, bo + 20, p6)
					bwriteu32(X, bo + 24, p7); local __rb = breadu32(X, 0);  bwriteu32(X, bo + 28, p8); local __rb = breadu32(X, 0)
					bwriteu32(X, bo + 32, p9);  bwriteu32(X, bo + 36, p10); local __rb = breadu32(X, 0)
					bwriteu32(X, bo + 40, p11); local __rb = breadu32(X, 0); bwriteu32(X, bo + 44, p12)
					bwriteu32(X, bo + 48, p13); local __rb = breadu32(X, 0); bwriteu32(X, bo + 52, p14); local __rb = breadu32(X, 0)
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

			p1  = band(p1  + x0,  MASK_32); p2  = band(p2  + x5,  MASK_32)
			p3  = band(p3  + x10, MASK_32); p4  = band(p4  + x15, MASK_32)
			p5  = band(p5  + x4,  MASK_32); p6  = band(p6  + x9,  MASK_32)
			p7  = band(p7  + x14, MASK_32); p8  = band(p8  + x3,  MASK_32)
			p9  = band(p9  + x8,  MASK_32); p10 = band(p10 + x13, MASK_32)
			p11 = band(p11 + x2,  MASK_32); p12 = band(p12 + x7,  MASK_32)
			p13 = band(p13 + x12, MASK_32); p14 = band(p14 + x1,  MASK_32)
			p15 = band(p15 + x6,  MASK_32); p16 = band(p16 + x11, MASK_32)
			bwriteu32(X, 4032,  p1);  bwriteu32(X, 4036,  p2); local __rb = breadu32(X, 0)
			bwriteu32(X, 4040,  p3);  bwriteu32(X, 4044,  p4); local __rb = breadu32(X, 0)
			bwriteu32(X, 4048,  p5); local __rb = breadu32(X, 0);  bwriteu32(X, 4052,  p6)
			bwriteu32(X, 4056,  p7); local __rb = breadu32(X, 0);  bwriteu32(X, 4060,  p8); local __rb = breadu32(X, 0)
			bwriteu32(X, 4064,  p9);  bwriteu32(X, 4068,  p10); local __rb = breadu32(X, 0)
			bwriteu32(X, 4072, p11); local __rb = breadu32(X, 0); bwriteu32(X, 4076, p12)
			bwriteu32(X, 4080, p13); local __rb = breadu32(X, 0); bwriteu32(X, 4084, p14); local __rb = breadu32(X, 0)
			bwriteu32(X, 4088, p15); bwriteu32(X, 4092, p16)
		end
		curStep = segEnd + 1
	end
	return pow2, mask, S0, S1, S2, wByte
end

-- Phase 3 Fused X^V + Inlined BlockMix (Kernel B: Unrolled Rounds 0-2)
local function runPhase3SliceUnroll(
	V: buffer, X: buffer, S0: buffer, S1: buffer, S2: buffer,
	ypStep: number, stepEnd: number, pow2: number, mask: number, wByte: number
): (number, number, buffer, buffer, buffer, number)
	local curStep = ypStep
	while curStep <= stepEnd and curStep < 2 do
		bcopy(V, curStep * 4096, X, 0, 4096)
		S0, S1, S2, wByte = ypBlockmixPwxform10_r32_plain(X, S0, S1, S2, wByte)
		curStep = curStep + 1
	end
	if curStep > stepEnd then
		return pow2, mask, S0, S1, S2, wByte
	end

	local p1  = breadu32(X, 4032);  local p2  = breadu32(X, 4036)
	local p3  = breadu32(X, 4040);  local p4  = breadu32(X, 4044)
	local p5  = breadu32(X, 4048);  local p6  = breadu32(X, 4052)
	local p7  = breadu32(X, 4056);  local p8  = breadu32(X, 4060)
	local p9  = breadu32(X, 4064);  local p10 = breadu32(X, 4068)
	local p11 = breadu32(X, 4072); local p12 = breadu32(X, 4076)
	local p13 = breadu32(X, 4080); local p14 = breadu32(X, 4084)
	local p15 = breadu32(X, 4088); local p16 = breadu32(X, 4092)

	while curStep <= stepEnd do
		while (pow2 * 2) <= curStep do
			pow2 = pow2 * 2
			mask = pow2 - 1
		end
		local segEnd = min(stepEnd, pow2 * 2 - 1)
		for step = curStep, segEnd do
			bcopy(V, step * 4096, X, 0, 4096)
			local jbase = (band(p1, mask) + (step - pow2)) * 4096
			local vEnd = jbase + 4032
			p1  = bxor(p1,  breadu32(V, vEnd));      p2  = bxor(p2,  breadu32(V, vEnd + 4))
			p3  = bxor(p3,  breadu32(V, vEnd + 8));  p4  = bxor(p4,  breadu32(V, vEnd + 12))
			p5  = bxor(p5,  breadu32(V, vEnd + 16)); p6  = bxor(p6,  breadu32(V, vEnd + 20))
			p7  = bxor(p7,  breadu32(V, vEnd + 24)); p8  = bxor(p8,  breadu32(V, vEnd + 28))
			p9  = bxor(p9,  breadu32(V, vEnd + 32)); p10 = bxor(p10, breadu32(V, vEnd + 36))
			p11 = bxor(p11, breadu32(V, vEnd + 40)); p12 = bxor(p12, breadu32(V, vEnd + 44))
			p13 = bxor(p13, breadu32(V, vEnd + 48)); p14 = bxor(p14, breadu32(V, vEnd + 52))
			p15 = bxor(p15, breadu32(V, vEnd + 56)); p16 = bxor(p16, breadu32(V, vEnd + 60))

			for blk = 0, 63 do
				local bo = blk * 64
				local vo = jbase + bo
				p1  = bxor(p1,  bxor(breadu32(X, bo),      breadu32(V, vo)))
				p2  = bxor(p2,  bxor(breadu32(X, bo + 4),  breadu32(V, vo + 4)))
				p3  = bxor(p3,  bxor(breadu32(X, bo + 8),  breadu32(V, vo + 8)))
				p4  = bxor(p4,  bxor(breadu32(X, bo + 12), breadu32(V, vo + 12)))
				p5  = bxor(p5,  bxor(breadu32(X, bo + 16), breadu32(V, vo + 16)))
				p6  = bxor(p6,  bxor(breadu32(X, bo + 20), breadu32(V, vo + 20)))
				p7  = bxor(p7,  bxor(breadu32(X, bo + 24), breadu32(V, vo + 24)))
				p8  = bxor(p8,  bxor(breadu32(X, bo + 28), breadu32(V, vo + 28)))
				p9  = bxor(p9,  bxor(breadu32(X, bo + 32), breadu32(V, vo + 32)))
				p10 = bxor(p10, bxor(breadu32(X, bo + 36), breadu32(V, vo + 36)))
				p11 = bxor(p11, bxor(breadu32(X, bo + 40), breadu32(V, vo + 40)))
				p12 = bxor(p12, bxor(breadu32(X, bo + 44), breadu32(V, vo + 44)))
				p13 = bxor(p13, bxor(breadu32(X, bo + 48), breadu32(V, vo + 48)))
				p14 = bxor(p14, bxor(breadu32(X, bo + 52), breadu32(V, vo + 52)))
				p15 = bxor(p15, bxor(breadu32(X, bo + 56), breadu32(V, vo + 56)))
				p16 = bxor(p16, bxor(breadu32(X, bo + 60), breadu32(V, vo + 60)))

				local s0b, s1b, xh0, xh1, q0, q1s, mhi, t, ts, c

				s0b = band(p1, MASK_15B); s1b = band(p2, MASK_15B)
				xh0 = band(p2, MASK_16); xh1 = rshift(p2, 16)
				q0 = p1 * xh0; q1s = (p1 * xh1) * INV_2E16; mhi = floor(q1s)
				t = (q0 + breadu32(S0, s0b)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = floor(ts)
				p1 = bxor((ts - c) * TWO_32, breadu32(S1, s1b))
				p2 = bxor(mhi + c + breadu32(S0, s0b + 4), breadu32(S1, s1b + 4))
				xh0 = band(p4, MASK_16); xh1 = rshift(p4, 16)
				q0 = p3 * xh0; q1s = (p3 * xh1) * INV_2E16; mhi = floor(q1s)
				t = (q0 + breadu32(S0, s0b + 8)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = floor(ts)
				p3 = bxor((ts - c) * TWO_32, breadu32(S1, s1b + 8))
				p4 = bxor(mhi + c + breadu32(S0, s0b + 12), breadu32(S1, s1b + 12))
				bwriteu32(S0, wByte, p1); bwriteu32(S0, wByte + 4, p2); local __rb = breadu32(S0, 0); bwriteu32(S0, wByte + 8, p3); bwriteu32(S0, wByte + 12, p4)

				s0b = band(p5, MASK_15B); s1b = band(p6, MASK_15B)
				xh0 = band(p6, MASK_16); xh1 = rshift(p6, 16)
				q0 = p5 * xh0; q1s = (p5 * xh1) * INV_2E16; mhi = floor(q1s)
				t = (q0 + breadu32(S0, s0b)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = floor(ts)
				p5 = bxor((ts - c) * TWO_32, breadu32(S1, s1b))
				p6 = bxor(mhi + c + breadu32(S0, s0b + 4), breadu32(S1, s1b + 4))
				xh0 = band(p8, MASK_16); xh1 = rshift(p8, 16)
				q0 = p7 * xh0; q1s = (p7 * xh1) * INV_2E16; mhi = floor(q1s)
				t = (q0 + breadu32(S0, s0b + 8)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = floor(ts)
				p7 = bxor((ts - c) * TWO_32, breadu32(S1, s1b + 8))
				p8 = bxor(mhi + c + breadu32(S0, s0b + 12), breadu32(S1, s1b + 12))
				bwriteu32(S1, wByte, p5); bwriteu32(S1, wByte + 4, p6); local __rb = breadu32(S1, 0); bwriteu32(S1, wByte + 8, p7); bwriteu32(S1, wByte + 12, p8)

				s0b = band(p9, MASK_15B); s1b = band(p10, MASK_15B)
				xh0 = band(p10, MASK_16); xh1 = rshift(p10, 16)
				q0 = p9 * xh0; q1s = (p9 * xh1) * INV_2E16; mhi = floor(q1s)
				t = (q0 + breadu32(S0, s0b)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = floor(ts)
				p9 = bxor((ts - c) * TWO_32, breadu32(S1, s1b))
				p10 = bxor(mhi + c + breadu32(S0, s0b + 4), breadu32(S1, s1b + 4))
				xh0 = band(p12, MASK_16); xh1 = rshift(p12, 16)
				q0 = p11 * xh0; q1s = (p11 * xh1) * INV_2E16; mhi = floor(q1s)
				t = (q0 + breadu32(S0, s0b + 8)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = floor(ts)
				p11 = bxor((ts - c) * TWO_32, breadu32(S1, s1b + 8))
				p12 = bxor(mhi + c + breadu32(S0, s0b + 12), breadu32(S1, s1b + 12))
				bwriteu32(S0, wByte + 16, p9); bwriteu32(S0, wByte + 20, p10); local __rb = breadu32(S0, 0); bwriteu32(S0, wByte + 24, p11); bwriteu32(S0, wByte + 28, p12)

				s0b = band(p13, MASK_15B); s1b = band(p14, MASK_15B)
				xh0 = band(p14, MASK_16); xh1 = rshift(p14, 16)
				q0 = p13 * xh0; q1s = (p13 * xh1) * INV_2E16; mhi = floor(q1s)
				t = (q0 + breadu32(S0, s0b)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = floor(ts)
				p13 = bxor((ts - c) * TWO_32, breadu32(S1, s1b))
				p14 = bxor(mhi + c + breadu32(S0, s0b + 4), breadu32(S1, s1b + 4))
				xh0 = band(p16, MASK_16); xh1 = rshift(p16, 16)
				q0 = p15 * xh0; q1s = (p15 * xh1) * INV_2E16; mhi = floor(q1s)
				t = (q0 + breadu32(S0, s0b + 8)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = floor(ts)
				p15 = bxor((ts - c) * TWO_32, breadu32(S1, s1b + 8))
				p16 = bxor(mhi + c + breadu32(S0, s0b + 12), breadu32(S1, s1b + 12))
				bwriteu32(S1, wByte + 16, p13); bwriteu32(S1, wByte + 20, p14); local __rb = breadu32(S1, 0); bwriteu32(S1, wByte + 24, p15); bwriteu32(S1, wByte + 28, p16)

				-- Round 1
				s0b = band(p1, MASK_15B); s1b = band(p2, MASK_15B)
				xh0 = band(p2, MASK_16); xh1 = rshift(p2, 16)
				q0 = p1 * xh0; q1s = (p1 * xh1) * INV_2E16; mhi = floor(q1s)
				t = (q0 + breadu32(S0, s0b)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = floor(ts)
				p1 = bxor((ts - c) * TWO_32, breadu32(S1, s1b))
				p2 = bxor(mhi + c + breadu32(S0, s0b + 4), breadu32(S1, s1b + 4))
				xh0 = band(p4, MASK_16); xh1 = rshift(p4, 16)
				q0 = p3 * xh0; q1s = (p3 * xh1) * INV_2E16; mhi = floor(q1s)
				t = (q0 + breadu32(S0, s0b + 8)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = floor(ts)
				p3 = bxor((ts - c) * TWO_32, breadu32(S1, s1b + 8))
				p4 = bxor(mhi + c + breadu32(S0, s0b + 12), breadu32(S1, s1b + 12))
				bwriteu32(S0, wByte + 32, p1); bwriteu32(S0, wByte + 36, p2); local __rb = breadu32(S0, 0); bwriteu32(S0, wByte + 40, p3); bwriteu32(S0, wByte + 44, p4)

				s0b = band(p5, MASK_15B); s1b = band(p6, MASK_15B)
				xh0 = band(p6, MASK_16); xh1 = rshift(p6, 16)
				q0 = p5 * xh0; q1s = (p5 * xh1) * INV_2E16; mhi = floor(q1s)
				t = (q0 + breadu32(S0, s0b)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = floor(ts)
				p5 = bxor((ts - c) * TWO_32, breadu32(S1, s1b))
				p6 = bxor(mhi + c + breadu32(S0, s0b + 4), breadu32(S1, s1b + 4))
				xh0 = band(p8, MASK_16); xh1 = rshift(p8, 16)
				q0 = p7 * xh0; q1s = (p7 * xh1) * INV_2E16; mhi = floor(q1s)
				t = (q0 + breadu32(S0, s0b + 8)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = floor(ts)
				p7 = bxor((ts - c) * TWO_32, breadu32(S1, s1b + 8))
				p8 = bxor(mhi + c + breadu32(S0, s0b + 12), breadu32(S1, s1b + 12))
				bwriteu32(S1, wByte + 32, p5); bwriteu32(S1, wByte + 36, p6); local __rb = breadu32(S1, 0); bwriteu32(S1, wByte + 40, p7); bwriteu32(S1, wByte + 44, p8)

				s0b = band(p9, MASK_15B); s1b = band(p10, MASK_15B)
				xh0 = band(p10, MASK_16); xh1 = rshift(p10, 16)
				q0 = p9 * xh0; q1s = (p9 * xh1) * INV_2E16; mhi = floor(q1s)
				t = (q0 + breadu32(S0, s0b)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = floor(ts)
				p9 = bxor((ts - c) * TWO_32, breadu32(S1, s1b))
				p10 = bxor(mhi + c + breadu32(S0, s0b + 4), breadu32(S1, s1b + 4))
				xh0 = band(p12, MASK_16); xh1 = rshift(p12, 16)
				q0 = p11 * xh0; q1s = (p11 * xh1) * INV_2E16; mhi = floor(q1s)
				t = (q0 + breadu32(S0, s0b + 8)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = floor(ts)
				p11 = bxor((ts - c) * TWO_32, breadu32(S1, s1b + 8))
				p12 = bxor(mhi + c + breadu32(S0, s0b + 12), breadu32(S1, s1b + 12))

				s0b = band(p13, MASK_15B); s1b = band(p14, MASK_15B)
				xh0 = band(p14, MASK_16); xh1 = rshift(p14, 16)
				q0 = p13 * xh0; q1s = (p13 * xh1) * INV_2E16; mhi = floor(q1s)
				t = (q0 + breadu32(S0, s0b)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = floor(ts)
				p13 = bxor((ts - c) * TWO_32, breadu32(S1, s1b))
				p14 = bxor(mhi + c + breadu32(S0, s0b + 4), breadu32(S1, s1b + 4))
				xh0 = band(p16, MASK_16); xh1 = rshift(p16, 16)
				q0 = p15 * xh0; q1s = (p15 * xh1) * INV_2E16; mhi = floor(q1s)
				t = (q0 + breadu32(S0, s0b + 8)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = floor(ts)
				p15 = bxor((ts - c) * TWO_32, breadu32(S1, s1b + 8))
				p16 = bxor(mhi + c + breadu32(S0, s0b + 12), breadu32(S1, s1b + 12))

				-- Round 2
				s0b = band(p1, MASK_15B); s1b = band(p2, MASK_15B)
				xh0 = band(p2, MASK_16); xh1 = rshift(p2, 16)
				q0 = p1 * xh0; q1s = (p1 * xh1) * INV_2E16; mhi = floor(q1s)
				t = (q0 + breadu32(S0, s0b)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = floor(ts)
				p1 = bxor((ts - c) * TWO_32, breadu32(S1, s1b))
				p2 = bxor(mhi + c + breadu32(S0, s0b + 4), breadu32(S1, s1b + 4))
				xh0 = band(p4, MASK_16); xh1 = rshift(p4, 16)
				q0 = p3 * xh0; q1s = (p3 * xh1) * INV_2E16; mhi = floor(q1s)
				t = (q0 + breadu32(S0, s0b + 8)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = floor(ts)
				p3 = bxor((ts - c) * TWO_32, breadu32(S1, s1b + 8))
				p4 = bxor(mhi + c + breadu32(S0, s0b + 12), breadu32(S1, s1b + 12))
				bwriteu32(S0, wByte + 48, p1); bwriteu32(S0, wByte + 52, p2); local __rb = breadu32(S0, 0); bwriteu32(S0, wByte + 56, p3); bwriteu32(S0, wByte + 60, p4)

				s0b = band(p5, MASK_15B); s1b = band(p6, MASK_15B)
				xh0 = band(p6, MASK_16); xh1 = rshift(p6, 16)
				q0 = p5 * xh0; q1s = (p5 * xh1) * INV_2E16; mhi = floor(q1s)
				t = (q0 + breadu32(S0, s0b)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = floor(ts)
				p5 = bxor((ts - c) * TWO_32, breadu32(S1, s1b))
				p6 = bxor(mhi + c + breadu32(S0, s0b + 4), breadu32(S1, s1b + 4))
				xh0 = band(p8, MASK_16); xh1 = rshift(p8, 16)
				q0 = p7 * xh0; q1s = (p7 * xh1) * INV_2E16; mhi = floor(q1s)
				t = (q0 + breadu32(S0, s0b + 8)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = floor(ts)
				p7 = bxor((ts - c) * TWO_32, breadu32(S1, s1b + 8))
				p8 = bxor(mhi + c + breadu32(S0, s0b + 12), breadu32(S1, s1b + 12))
				bwriteu32(S1, wByte + 48, p5); bwriteu32(S1, wByte + 52, p6); local __rb = breadu32(S1, 0); bwriteu32(S1, wByte + 56, p7); bwriteu32(S1, wByte + 60, p8)

				s0b = band(p9, MASK_15B); s1b = band(p10, MASK_15B)
				xh0 = band(p10, MASK_16); xh1 = rshift(p10, 16)
				q0 = p9 * xh0; q1s = (p9 * xh1) * INV_2E16; mhi = floor(q1s)
				t = (q0 + breadu32(S0, s0b)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = floor(ts)
				p9 = bxor((ts - c) * TWO_32, breadu32(S1, s1b))
				p10 = bxor(mhi + c + breadu32(S0, s0b + 4), breadu32(S1, s1b + 4))
				xh0 = band(p12, MASK_16); xh1 = rshift(p12, 16)
				q0 = p11 * xh0; q1s = (p11 * xh1) * INV_2E16; mhi = floor(q1s)
				t = (q0 + breadu32(S0, s0b + 8)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = floor(ts)
				p11 = bxor((ts - c) * TWO_32, breadu32(S1, s1b + 8))
				p12 = bxor(mhi + c + breadu32(S0, s0b + 12), breadu32(S1, s1b + 12))

				s0b = band(p13, MASK_15B); s1b = band(p14, MASK_15B)
				xh0 = band(p14, MASK_16); xh1 = rshift(p14, 16)
				q0 = p13 * xh0; q1s = (p13 * xh1) * INV_2E16; mhi = floor(q1s)
				t = (q0 + breadu32(S0, s0b)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = floor(ts)
				p13 = bxor((ts - c) * TWO_32, breadu32(S1, s1b))
				p14 = bxor(mhi + c + breadu32(S0, s0b + 4), breadu32(S1, s1b + 4))
				xh0 = band(p16, MASK_16); xh1 = rshift(p16, 16)
				q0 = p15 * xh0; q1s = (p15 * xh1) * INV_2E16; mhi = floor(q1s)
				t = (q0 + breadu32(S0, s0b + 8)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = floor(ts)
				p15 = bxor((ts - c) * TWO_32, breadu32(S1, s1b + 8))
				p16 = bxor(mhi + c + breadu32(S0, s0b + 12), breadu32(S1, s1b + 12))

				S0, S1, S2 = S2, S0, S1
				wByte = band(wByte + 64, S_MASK)
				if blk < 63 then
					bwriteu32(X, bo,      p1);  bwriteu32(X, bo + 4,  p2); local __rb = breadu32(X, 0)
					bwriteu32(X, bo + 8,  p3);  bwriteu32(X, bo + 12, p4); local __rb = breadu32(X, 0)
					bwriteu32(X, bo + 16, p5); local __rb = breadu32(X, 0);  bwriteu32(X, bo + 20, p6)
					bwriteu32(X, bo + 24, p7); local __rb = breadu32(X, 0);  bwriteu32(X, bo + 28, p8); local __rb = breadu32(X, 0)
					bwriteu32(X, bo + 32, p9);  bwriteu32(X, bo + 36, p10); local __rb = breadu32(X, 0)
					bwriteu32(X, bo + 40, p11); local __rb = breadu32(X, 0); bwriteu32(X, bo + 44, p12)
					bwriteu32(X, bo + 48, p13); local __rb = breadu32(X, 0); bwriteu32(X, bo + 52, p14); local __rb = breadu32(X, 0)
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

			p1  = band(p1  + x0,  MASK_32); p2  = band(p2  + x5,  MASK_32)
			p3  = band(p3  + x10, MASK_32); p4  = band(p4  + x15, MASK_32)
			p5  = band(p5  + x4,  MASK_32); p6  = band(p6  + x9,  MASK_32)
			p7  = band(p7  + x14, MASK_32); p8  = band(p8  + x3,  MASK_32)
			p9  = band(p9  + x8,  MASK_32); p10 = band(p10 + x13, MASK_32)
			p11 = band(p11 + x2,  MASK_32); p12 = band(p12 + x7,  MASK_32)
			p13 = band(p13 + x12, MASK_32); p14 = band(p14 + x1,  MASK_32)
			p15 = band(p15 + x6,  MASK_32); p16 = band(p16 + x11, MASK_32)
			bwriteu32(X, 4032,  p1);  bwriteu32(X, 4036,  p2); local __rb = breadu32(X, 0)
			bwriteu32(X, 4040,  p3);  bwriteu32(X, 4044,  p4); local __rb = breadu32(X, 0)
			bwriteu32(X, 4048,  p5); local __rb = breadu32(X, 0);  bwriteu32(X, 4052,  p6)
			bwriteu32(X, 4056,  p7); local __rb = breadu32(X, 0);  bwriteu32(X, 4060,  p8); local __rb = breadu32(X, 0)
			bwriteu32(X, 4064,  p9);  bwriteu32(X, 4068,  p10); local __rb = breadu32(X, 0)
			bwriteu32(X, 4072, p11); local __rb = breadu32(X, 0); bwriteu32(X, 4076, p12)
			bwriteu32(X, 4080, p13); local __rb = breadu32(X, 0); bwriteu32(X, 4084, p14); local __rb = breadu32(X, 0)
			bwriteu32(X, 4088, p15); bwriteu32(X, 4092, p16)
		end
		curStep = segEnd + 1
	end
	return pow2, mask, S0, S1, S2, wByte
end

-- Phase 4 step 683 terminal pruning (no V[j] write-back, reuses plain r=32 BlockMix)
local function runPhase4FinalStep683(
	V: buffer, X: buffer, S0: buffer, S1: buffer, S2: buffer, wByte: number
): (buffer, buffer, buffer, number)
	local jbase = band(breadu32(X, 4032), V_MASK) * 4096
	for m = 0, 4032, 64 do
		local vb = jbase + m
		bwriteu32(X, m,      bxor(breadu32(X, m),      breadu32(V, vb)))
		bwriteu32(X, m + 4,  bxor(breadu32(X, m + 4),  breadu32(V, vb + 4))); local __rb = breadu32(X, 0)
		bwriteu32(X, m + 8,  bxor(breadu32(X, m + 8),  breadu32(V, vb + 8)))
		bwriteu32(X, m + 12, bxor(breadu32(X, m + 12), breadu32(V, vb + 12))); local __rb = breadu32(X, 0)
		bwriteu32(X, m + 16, bxor(breadu32(X, m + 16), breadu32(V, vb + 16))); local __rb = breadu32(X, 0)
		bwriteu32(X, m + 20, bxor(breadu32(X, m + 20), breadu32(V, vb + 20)))
		bwriteu32(X, m + 24, bxor(breadu32(X, m + 24), breadu32(V, vb + 24))); local __rb = breadu32(X, 0)
		bwriteu32(X, m + 28, bxor(breadu32(X, m + 28), breadu32(V, vb + 28))); local __rb = breadu32(X, 0)
		bwriteu32(X, m + 32, bxor(breadu32(X, m + 32), breadu32(V, vb + 32)))
		bwriteu32(X, m + 36, bxor(breadu32(X, m + 36), breadu32(V, vb + 36))); local __rb = breadu32(X, 0)
		bwriteu32(X, m + 40, bxor(breadu32(X, m + 40), breadu32(V, vb + 40))); local __rb = breadu32(X, 0)
		bwriteu32(X, m + 44, bxor(breadu32(X, m + 44), breadu32(V, vb + 44)))
		bwriteu32(X, m + 48, bxor(breadu32(X, m + 48), breadu32(V, vb + 48))); local __rb = breadu32(X, 0)
		bwriteu32(X, m + 52, bxor(breadu32(X, m + 52), breadu32(V, vb + 52))); local __rb = breadu32(X, 0)
		bwriteu32(X, m + 56, bxor(breadu32(X, m + 56), breadu32(V, vb + 56)))
		bwriteu32(X, m + 60, bxor(breadu32(X, m + 60), breadu32(V, vb + 60)))
	end
	return ypBlockmixPwxform10_r32_plain(X, S0, S1, S2, wByte)
end

-- Phase 4 Fused X^V + V[j] Write-Back (Kernel A: Looped)
local function runPhase4SliceLoop(
	V: buffer, X: buffer, S0: buffer, S1: buffer, S2: buffer,
	ypStep: number, stepEnd: number, wByte: number
): (buffer, buffer, buffer, number)
	local normalEnd = min(stepEnd, 682)
	if ypStep <= normalEnd then
		local p1  = breadu32(X, 4032);  local p2  = breadu32(X, 4036)
		local p3  = breadu32(X, 4040);  local p4  = breadu32(X, 4044)
		local p5  = breadu32(X, 4048);  local p6  = breadu32(X, 4052)
		local p7  = breadu32(X, 4056);  local p8  = breadu32(X, 4060)
		local p9  = breadu32(X, 4064);  local p10 = breadu32(X, 4068)
		local p11 = breadu32(X, 4072); local p12 = breadu32(X, 4076)
		local p13 = breadu32(X, 4080); local p14 = breadu32(X, 4084)
		local p15 = breadu32(X, 4088); local p16 = breadu32(X, 4092)

		for _ = ypStep, normalEnd do
			local jbase = band(p1, V_MASK) * 4096
			local vEnd = jbase + 4032
			p1  = bxor(p1,  breadu32(V, vEnd));      p2  = bxor(p2,  breadu32(V, vEnd + 4))
			p3  = bxor(p3,  breadu32(V, vEnd + 8));  p4  = bxor(p4,  breadu32(V, vEnd + 12))
			p5  = bxor(p5,  breadu32(V, vEnd + 16)); p6  = bxor(p6,  breadu32(V, vEnd + 20))
			p7  = bxor(p7,  breadu32(V, vEnd + 24)); p8  = bxor(p8,  breadu32(V, vEnd + 28))
			p9  = bxor(p9,  breadu32(V, vEnd + 32)); p10 = bxor(p10, breadu32(V, vEnd + 36))
			p11 = bxor(p11, breadu32(V, vEnd + 40)); p12 = bxor(p12, breadu32(V, vEnd + 44))
			p13 = bxor(p13, breadu32(V, vEnd + 48)); p14 = bxor(p14, breadu32(V, vEnd + 52))
			p15 = bxor(p15, breadu32(V, vEnd + 56)); p16 = bxor(p16, breadu32(V, vEnd + 60))

			for blk = 0, 63 do
				local bo = blk * 64
				local vo = jbase + bo
				local y1  = bxor(breadu32(X, bo),      breadu32(V, vo))
				local y2  = bxor(breadu32(X, bo + 4),  breadu32(V, vo + 4))
				local y3  = bxor(breadu32(X, bo + 8),  breadu32(V, vo + 8))
				local y4  = bxor(breadu32(X, bo + 12), breadu32(V, vo + 12))
				local y5  = bxor(breadu32(X, bo + 16), breadu32(V, vo + 16))
				local y6  = bxor(breadu32(X, bo + 20), breadu32(V, vo + 20))
				local y7  = bxor(breadu32(X, bo + 24), breadu32(V, vo + 24))
				local y8  = bxor(breadu32(X, bo + 28), breadu32(V, vo + 28))
				local y9  = bxor(breadu32(X, bo + 32), breadu32(V, vo + 32))
				local y10 = bxor(breadu32(X, bo + 36), breadu32(V, vo + 36))
				local y11 = bxor(breadu32(X, bo + 40), breadu32(V, vo + 40))
				local y12 = bxor(breadu32(X, bo + 44), breadu32(V, vo + 44))
				local y13 = bxor(breadu32(X, bo + 48), breadu32(V, vo + 48))
				local y14 = bxor(breadu32(X, bo + 52), breadu32(V, vo + 52))
				local y15 = bxor(breadu32(X, bo + 56), breadu32(V, vo + 56))
				local y16 = bxor(breadu32(X, bo + 60), breadu32(V, vo + 60))

				bwriteu32(V, vo,      y1);  bwriteu32(V, vo + 4,  y2); local __rb = breadu32(V, 0)
				bwriteu32(V, vo + 8,  y3);  bwriteu32(V, vo + 12, y4); local __rb = breadu32(V, 0)
				bwriteu32(V, vo + 16, y5); local __rb = breadu32(V, 0);  bwriteu32(V, vo + 20, y6)
				bwriteu32(V, vo + 24, y7); local __rb = breadu32(V, 0);  bwriteu32(V, vo + 28, y8); local __rb = breadu32(V, 0)
				bwriteu32(V, vo + 32, y9);  bwriteu32(V, vo + 36, y10); local __rb = breadu32(V, 0)
				bwriteu32(V, vo + 40, y11); local __rb = breadu32(V, 0); bwriteu32(V, vo + 44, y12)
				bwriteu32(V, vo + 48, y13); local __rb = breadu32(V, 0); bwriteu32(V, vo + 52, y14); local __rb = breadu32(V, 0)
				bwriteu32(V, vo + 56, y15); bwriteu32(V, vo + 60, y16)

				p1  = bxor(p1,  y1);  p2  = bxor(p2,  y2);  p3  = bxor(p3,  y3);  p4  = bxor(p4,  y4)
				p5  = bxor(p5,  y5);  p6  = bxor(p6,  y6);  p7  = bxor(p7,  y7);  p8  = bxor(p8,  y8)
				p9  = bxor(p9,  y9);  p10 = bxor(p10, y10); p11 = bxor(p11, y11); p12 = bxor(p12, y12)
				p13 = bxor(p13, y13); p14 = bxor(p14, y14); p15 = bxor(p15, y15); p16 = bxor(p16, y16)

				local s0b, s1b, xh0, xh1, q0, q1s, mhi, t, ts, c

				s0b = band(p1, MASK_15B); s1b = band(p2, MASK_15B)
				xh0 = band(p2, MASK_16); xh1 = rshift(p2, 16)
				q0 = p1 * xh0; q1s = (p1 * xh1) * INV_2E16; mhi = floor(q1s)
				t = (q0 + breadu32(S0, s0b)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = floor(ts)
				p1 = bxor((ts - c) * TWO_32, breadu32(S1, s1b))
				p2 = bxor(mhi + c + breadu32(S0, s0b + 4), breadu32(S1, s1b + 4))
				xh0 = band(p4, MASK_16); xh1 = rshift(p4, 16)
				q0 = p3 * xh0; q1s = (p3 * xh1) * INV_2E16; mhi = floor(q1s)
				t = (q0 + breadu32(S0, s0b + 8)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = floor(ts)
				p3 = bxor((ts - c) * TWO_32, breadu32(S1, s1b + 8))
				p4 = bxor(mhi + c + breadu32(S0, s0b + 12), breadu32(S1, s1b + 12))
				bwriteu32(S0, wByte, p1); bwriteu32(S0, wByte + 4, p2); local __rb = breadu32(S0, 0); bwriteu32(S0, wByte + 8, p3); bwriteu32(S0, wByte + 12, p4)

				s0b = band(p5, MASK_15B); s1b = band(p6, MASK_15B)
				xh0 = band(p6, MASK_16); xh1 = rshift(p6, 16)
				q0 = p5 * xh0; q1s = (p5 * xh1) * INV_2E16; mhi = floor(q1s)
				t = (q0 + breadu32(S0, s0b)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = floor(ts)
				p5 = bxor((ts - c) * TWO_32, breadu32(S1, s1b))
				p6 = bxor(mhi + c + breadu32(S0, s0b + 4), breadu32(S1, s1b + 4))
				xh0 = band(p8, MASK_16); xh1 = rshift(p8, 16)
				q0 = p7 * xh0; q1s = (p7 * xh1) * INV_2E16; mhi = floor(q1s)
				t = (q0 + breadu32(S0, s0b + 8)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = floor(ts)
				p7 = bxor((ts - c) * TWO_32, breadu32(S1, s1b + 8))
				p8 = bxor(mhi + c + breadu32(S0, s0b + 12), breadu32(S1, s1b + 12))
				bwriteu32(S1, wByte, p5); bwriteu32(S1, wByte + 4, p6); local __rb = breadu32(S1, 0); bwriteu32(S1, wByte + 8, p7); bwriteu32(S1, wByte + 12, p8)

				s0b = band(p9, MASK_15B); s1b = band(p10, MASK_15B)
				xh0 = band(p10, MASK_16); xh1 = rshift(p10, 16)
				q0 = p9 * xh0; q1s = (p9 * xh1) * INV_2E16; mhi = floor(q1s)
				t = (q0 + breadu32(S0, s0b)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = floor(ts)
				p9 = bxor((ts - c) * TWO_32, breadu32(S1, s1b))
				p10 = bxor(mhi + c + breadu32(S0, s0b + 4), breadu32(S1, s1b + 4))
				xh0 = band(p12, MASK_16); xh1 = rshift(p12, 16)
				q0 = p11 * xh0; q1s = (p11 * xh1) * INV_2E16; mhi = floor(q1s)
				t = (q0 + breadu32(S0, s0b + 8)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = floor(ts)
				p11 = bxor((ts - c) * TWO_32, breadu32(S1, s1b + 8))
				p12 = bxor(mhi + c + breadu32(S0, s0b + 12), breadu32(S1, s1b + 12))
				local w16 = wByte + 16
				bwriteu32(S0, w16, p9); bwriteu32(S0, w16 + 4, p10); local __rb = breadu32(S0, 0); bwriteu32(S0, w16 + 8, p11); bwriteu32(S0, w16 + 12, p12)

				s0b = band(p13, MASK_15B); s1b = band(p14, MASK_15B)
				xh0 = band(p14, MASK_16); xh1 = rshift(p14, 16)
				q0 = p13 * xh0; q1s = (p13 * xh1) * INV_2E16; mhi = floor(q1s)
				t = (q0 + breadu32(S0, s0b)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = floor(ts)
				p13 = bxor((ts - c) * TWO_32, breadu32(S1, s1b))
				p14 = bxor(mhi + c + breadu32(S0, s0b + 4), breadu32(S1, s1b + 4))
				xh0 = band(p16, MASK_16); xh1 = rshift(p16, 16)
				q0 = p15 * xh0; q1s = (p15 * xh1) * INV_2E16; mhi = floor(q1s)
				t = (q0 + breadu32(S0, s0b + 8)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = floor(ts)
				p15 = bxor((ts - c) * TWO_32, breadu32(S1, s1b + 8))
				p16 = bxor(mhi + c + breadu32(S0, s0b + 12), breadu32(S1, s1b + 12))
				bwriteu32(S1, w16, p13); bwriteu32(S1, w16 + 4, p14); local __rb = breadu32(S1, 0); bwriteu32(S1, w16 + 8, p15); bwriteu32(S1, w16 + 12, p16)

				local wR = wByte + 32
				for _ = 1, 2 do
					s0b = band(p1, MASK_15B); s1b = band(p2, MASK_15B)
					xh0 = band(p2, MASK_16); xh1 = rshift(p2, 16)
					q0 = p1 * xh0; q1s = (p1 * xh1) * INV_2E16; mhi = floor(q1s)
					t = (q0 + breadu32(S0, s0b)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = floor(ts)
					p1 = bxor((ts - c) * TWO_32, breadu32(S1, s1b))
					p2 = bxor(mhi + c + breadu32(S0, s0b + 4), breadu32(S1, s1b + 4))
					xh0 = band(p4, MASK_16); xh1 = rshift(p4, 16)
					q0 = p3 * xh0; q1s = (p3 * xh1) * INV_2E16; mhi = floor(q1s)
					t = (q0 + breadu32(S0, s0b + 8)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = floor(ts)
					p3 = bxor((ts - c) * TWO_32, breadu32(S1, s1b + 8))
					p4 = bxor(mhi + c + breadu32(S0, s0b + 12), breadu32(S1, s1b + 12))
					bwriteu32(S0, wR, p1); bwriteu32(S0, wR + 4, p2); local __rb = breadu32(S0, 0); bwriteu32(S0, wR + 8, p3); bwriteu32(S0, wR + 12, p4)

					s0b = band(p5, MASK_15B); s1b = band(p6, MASK_15B)
					xh0 = band(p6, MASK_16); xh1 = rshift(p6, 16)
					q0 = p5 * xh0; q1s = (p5 * xh1) * INV_2E16; mhi = floor(q1s)
					t = (q0 + breadu32(S0, s0b)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = floor(ts)
					p5 = bxor((ts - c) * TWO_32, breadu32(S1, s1b))
					p6 = bxor(mhi + c + breadu32(S0, s0b + 4), breadu32(S1, s1b + 4))
					xh0 = band(p8, MASK_16); xh1 = rshift(p8, 16)
					q0 = p7 * xh0; q1s = (p7 * xh1) * INV_2E16; mhi = floor(q1s)
					t = (q0 + breadu32(S0, s0b + 8)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = floor(ts)
					p7 = bxor((ts - c) * TWO_32, breadu32(S1, s1b + 8))
					p8 = bxor(mhi + c + breadu32(S0, s0b + 12), breadu32(S1, s1b + 12))
					bwriteu32(S1, wR, p5); bwriteu32(S1, wR + 4, p6); local __rb = breadu32(S1, 0); bwriteu32(S1, wR + 8, p7); bwriteu32(S1, wR + 12, p8)
					wR = wR + 16

					s0b = band(p9, MASK_15B); s1b = band(p10, MASK_15B)
					xh0 = band(p10, MASK_16); xh1 = rshift(p10, 16)
					q0 = p9 * xh0; q1s = (p9 * xh1) * INV_2E16; mhi = floor(q1s)
					t = (q0 + breadu32(S0, s0b)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = floor(ts)
					p9 = bxor((ts - c) * TWO_32, breadu32(S1, s1b))
					p10 = bxor(mhi + c + breadu32(S0, s0b + 4), breadu32(S1, s1b + 4))
					xh0 = band(p12, MASK_16); xh1 = rshift(p12, 16)
					q0 = p11 * xh0; q1s = (p11 * xh1) * INV_2E16; mhi = floor(q1s)
					t = (q0 + breadu32(S0, s0b + 8)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = floor(ts)
					p11 = bxor((ts - c) * TWO_32, breadu32(S1, s1b + 8))
					p12 = bxor(mhi + c + breadu32(S0, s0b + 12), breadu32(S1, s1b + 12))

					s0b = band(p13, MASK_15B); s1b = band(p14, MASK_15B)
					xh0 = band(p14, MASK_16); xh1 = rshift(p14, 16)
					q0 = p13 * xh0; q1s = (p13 * xh1) * INV_2E16; mhi = floor(q1s)
					t = (q0 + breadu32(S0, s0b)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = floor(ts)
					p13 = bxor((ts - c) * TWO_32, breadu32(S1, s1b))
					p14 = bxor(mhi + c + breadu32(S0, s0b + 4), breadu32(S1, s1b + 4))
					xh0 = band(p16, MASK_16); xh1 = rshift(p16, 16)
					q0 = p15 * xh0; q1s = (p15 * xh1) * INV_2E16; mhi = floor(q1s)
					t = (q0 + breadu32(S0, s0b + 8)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = floor(ts)
					p15 = bxor((ts - c) * TWO_32, breadu32(S1, s1b + 8))
					p16 = bxor(mhi + c + breadu32(S0, s0b + 12), breadu32(S1, s1b + 12))
				end

				S0, S1, S2 = S2, S0, S1
				wByte = band(wByte + 64, S_MASK)
				if blk < 63 then
					bwriteu32(X, bo,      p1);  bwriteu32(X, bo + 4,  p2); local __rb = breadu32(X, 0)
					bwriteu32(X, bo + 8,  p3);  bwriteu32(X, bo + 12, p4); local __rb = breadu32(X, 0)
					bwriteu32(X, bo + 16, p5); local __rb = breadu32(X, 0);  bwriteu32(X, bo + 20, p6)
					bwriteu32(X, bo + 24, p7); local __rb = breadu32(X, 0);  bwriteu32(X, bo + 28, p8); local __rb = breadu32(X, 0)
					bwriteu32(X, bo + 32, p9);  bwriteu32(X, bo + 36, p10); local __rb = breadu32(X, 0)
					bwriteu32(X, bo + 40, p11); local __rb = breadu32(X, 0); bwriteu32(X, bo + 44, p12)
					bwriteu32(X, bo + 48, p13); local __rb = breadu32(X, 0); bwriteu32(X, bo + 52, p14); local __rb = breadu32(X, 0)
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

			p1  = band(p1  + x0,  MASK_32); p2  = band(p2  + x5,  MASK_32)
			p3  = band(p3  + x10, MASK_32); p4  = band(p4  + x15, MASK_32)
			p5  = band(p5  + x4,  MASK_32); p6  = band(p6  + x9,  MASK_32)
			p7  = band(p7  + x14, MASK_32); p8  = band(p8  + x3,  MASK_32)
			p9  = band(p9  + x8,  MASK_32); p10 = band(p10 + x13, MASK_32)
			p11 = band(p11 + x2,  MASK_32); p12 = band(p12 + x7,  MASK_32)
			p13 = band(p13 + x12, MASK_32); p14 = band(p14 + x1,  MASK_32)
			p15 = band(p15 + x6,  MASK_32); p16 = band(p16 + x11, MASK_32)
			bwriteu32(X, 4032,  p1);  bwriteu32(X, 4036,  p2); local __rb = breadu32(X, 0)
			bwriteu32(X, 4040,  p3);  bwriteu32(X, 4044,  p4); local __rb = breadu32(X, 0)
			bwriteu32(X, 4048,  p5); local __rb = breadu32(X, 0);  bwriteu32(X, 4052,  p6)
			bwriteu32(X, 4056,  p7); local __rb = breadu32(X, 0);  bwriteu32(X, 4060,  p8); local __rb = breadu32(X, 0)
			bwriteu32(X, 4064,  p9);  bwriteu32(X, 4068,  p10); local __rb = breadu32(X, 0)
			bwriteu32(X, 4072, p11); local __rb = breadu32(X, 0); bwriteu32(X, 4076, p12)
			bwriteu32(X, 4080, p13); local __rb = breadu32(X, 0); bwriteu32(X, 4084, p14); local __rb = breadu32(X, 0)
			bwriteu32(X, 4088, p15); bwriteu32(X, 4092, p16)
		end
	end

	if stepEnd == 683 then
		return runPhase4FinalStep683(V, X, S0, S1, S2, wByte)
	end
	return S0, S1, S2, wByte
end

-- Phase 4 Fused X^V + V[j] Write-Back (Kernel B: Unrolled Rounds 0-2)
local function runPhase4SliceUnroll(
	V: buffer, X: buffer, S0: buffer, S1: buffer, S2: buffer,
	ypStep: number, stepEnd: number, wByte: number
): (buffer, buffer, buffer, number)
	local normalEnd = min(stepEnd, 682)
	if ypStep <= normalEnd then
		local p1  = breadu32(X, 4032);  local p2  = breadu32(X, 4036)
		local p3  = breadu32(X, 4040);  local p4  = breadu32(X, 4044)
		local p5  = breadu32(X, 4048);  local p6  = breadu32(X, 4052)
		local p7  = breadu32(X, 4056);  local p8  = breadu32(X, 4060)
		local p9  = breadu32(X, 4064);  local p10 = breadu32(X, 4068)
		local p11 = breadu32(X, 4072); local p12 = breadu32(X, 4076)
		local p13 = breadu32(X, 4080); local p14 = breadu32(X, 4084)
		local p15 = breadu32(X, 4088); local p16 = breadu32(X, 4092)

		for _ = ypStep, normalEnd do
			local jbase = band(p1, V_MASK) * 4096
			local vEnd = jbase + 4032
			p1  = bxor(p1,  breadu32(V, vEnd));      p2  = bxor(p2,  breadu32(V, vEnd + 4))
			p3  = bxor(p3,  breadu32(V, vEnd + 8));  p4  = bxor(p4,  breadu32(V, vEnd + 12))
			p5  = bxor(p5,  breadu32(V, vEnd + 16)); p6  = bxor(p6,  breadu32(V, vEnd + 20))
			p7  = bxor(p7,  breadu32(V, vEnd + 24)); p8  = bxor(p8,  breadu32(V, vEnd + 28))
			p9  = bxor(p9,  breadu32(V, vEnd + 32)); p10 = bxor(p10, breadu32(V, vEnd + 36))
			p11 = bxor(p11, breadu32(V, vEnd + 40)); p12 = bxor(p12, breadu32(V, vEnd + 44))
			p13 = bxor(p13, breadu32(V, vEnd + 48)); p14 = bxor(p14, breadu32(V, vEnd + 52))
			p15 = bxor(p15, breadu32(V, vEnd + 56)); p16 = bxor(p16, breadu32(V, vEnd + 60))

			for blk = 0, 63 do
				local bo = blk * 64
				local vo = jbase + bo
				local y1  = bxor(breadu32(X, bo),      breadu32(V, vo))
				local y2  = bxor(breadu32(X, bo + 4),  breadu32(V, vo + 4))
				local y3  = bxor(breadu32(X, bo + 8),  breadu32(V, vo + 8))
				local y4  = bxor(breadu32(X, bo + 12), breadu32(V, vo + 12))
				local y5  = bxor(breadu32(X, bo + 16), breadu32(V, vo + 16))
				local y6  = bxor(breadu32(X, bo + 20), breadu32(V, vo + 20))
				local y7  = bxor(breadu32(X, bo + 24), breadu32(V, vo + 24))
				local y8  = bxor(breadu32(X, bo + 28), breadu32(V, vo + 28))
				local y9  = bxor(breadu32(X, bo + 32), breadu32(V, vo + 32))
				local y10 = bxor(breadu32(X, bo + 36), breadu32(V, vo + 36))
				local y11 = bxor(breadu32(X, bo + 40), breadu32(V, vo + 40))
				local y12 = bxor(breadu32(X, bo + 44), breadu32(V, vo + 44))
				local y13 = bxor(breadu32(X, bo + 48), breadu32(V, vo + 48))
				local y14 = bxor(breadu32(X, bo + 52), breadu32(V, vo + 52))
				local y15 = bxor(breadu32(X, bo + 56), breadu32(V, vo + 56))
				local y16 = bxor(breadu32(X, bo + 60), breadu32(V, vo + 60))

				bwriteu32(V, vo,      y1);  bwriteu32(V, vo + 4,  y2); local __rb = breadu32(V, 0)
				bwriteu32(V, vo + 8,  y3);  bwriteu32(V, vo + 12, y4); local __rb = breadu32(V, 0)
				bwriteu32(V, vo + 16, y5); local __rb = breadu32(V, 0);  bwriteu32(V, vo + 20, y6)
				bwriteu32(V, vo + 24, y7); local __rb = breadu32(V, 0);  bwriteu32(V, vo + 28, y8); local __rb = breadu32(V, 0)
				bwriteu32(V, vo + 32, y9);  bwriteu32(V, vo + 36, y10); local __rb = breadu32(V, 0)
				bwriteu32(V, vo + 40, y11); local __rb = breadu32(V, 0); bwriteu32(V, vo + 44, y12)
				bwriteu32(V, vo + 48, y13); local __rb = breadu32(V, 0); bwriteu32(V, vo + 52, y14); local __rb = breadu32(V, 0)
				bwriteu32(V, vo + 56, y15); bwriteu32(V, vo + 60, y16)

				p1  = bxor(p1,  y1);  p2  = bxor(p2,  y2);  p3  = bxor(p3,  y3);  p4  = bxor(p4,  y4)
				p5  = bxor(p5,  y5);  p6  = bxor(p6,  y6);  p7  = bxor(p7,  y7);  p8  = bxor(p8,  y8)
				p9  = bxor(p9,  y9);  p10 = bxor(p10, y10); p11 = bxor(p11, y11); p12 = bxor(p12, y12)
				p13 = bxor(p13, y13); p14 = bxor(p14, y14); p15 = bxor(p15, y15); p16 = bxor(p16, y16)

				local s0b, s1b, xh0, xh1, q0, q1s, mhi, t, ts, c

				-- Round 0
				s0b = band(p1, MASK_15B); s1b = band(p2, MASK_15B)
				xh0 = band(p2, MASK_16); xh1 = rshift(p2, 16)
				q0 = p1 * xh0; q1s = (p1 * xh1) * INV_2E16; mhi = floor(q1s)
				t = (q0 + breadu32(S0, s0b)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = floor(ts)
				p1 = bxor((ts - c) * TWO_32, breadu32(S1, s1b))
				p2 = bxor(mhi + c + breadu32(S0, s0b + 4), breadu32(S1, s1b + 4))
				xh0 = band(p4, MASK_16); xh1 = rshift(p4, 16)
				q0 = p3 * xh0; q1s = (p3 * xh1) * INV_2E16; mhi = floor(q1s)
				t = (q0 + breadu32(S0, s0b + 8)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = floor(ts)
				p3 = bxor((ts - c) * TWO_32, breadu32(S1, s1b + 8))
				p4 = bxor(mhi + c + breadu32(S0, s0b + 12), breadu32(S1, s1b + 12))
				bwriteu32(S0, wByte, p1); bwriteu32(S0, wByte + 4, p2); local __rb = breadu32(S0, 0); bwriteu32(S0, wByte + 8, p3); bwriteu32(S0, wByte + 12, p4)

				s0b = band(p5, MASK_15B); s1b = band(p6, MASK_15B)
				xh0 = band(p6, MASK_16); xh1 = rshift(p6, 16)
				q0 = p5 * xh0; q1s = (p5 * xh1) * INV_2E16; mhi = floor(q1s)
				t = (q0 + breadu32(S0, s0b)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = floor(ts)
				p5 = bxor((ts - c) * TWO_32, breadu32(S1, s1b))
				p6 = bxor(mhi + c + breadu32(S0, s0b + 4), breadu32(S1, s1b + 4))
				xh0 = band(p8, MASK_16); xh1 = rshift(p8, 16)
				q0 = p7 * xh0; q1s = (p7 * xh1) * INV_2E16; mhi = floor(q1s)
				t = (q0 + breadu32(S0, s0b + 8)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = floor(ts)
				p7 = bxor((ts - c) * TWO_32, breadu32(S1, s1b + 8))
				p8 = bxor(mhi + c + breadu32(S0, s0b + 12), breadu32(S1, s1b + 12))
				bwriteu32(S1, wByte, p5); bwriteu32(S1, wByte + 4, p6); local __rb = breadu32(S1, 0); bwriteu32(S1, wByte + 8, p7); bwriteu32(S1, wByte + 12, p8)

				s0b = band(p9, MASK_15B); s1b = band(p10, MASK_15B)
				xh0 = band(p10, MASK_16); xh1 = rshift(p10, 16)
				q0 = p9 * xh0; q1s = (p9 * xh1) * INV_2E16; mhi = floor(q1s)
				t = (q0 + breadu32(S0, s0b)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = floor(ts)
				p9 = bxor((ts - c) * TWO_32, breadu32(S1, s1b))
				p10 = bxor(mhi + c + breadu32(S0, s0b + 4), breadu32(S1, s1b + 4))
				xh0 = band(p12, MASK_16); xh1 = rshift(p12, 16)
				q0 = p11 * xh0; q1s = (p11 * xh1) * INV_2E16; mhi = floor(q1s)
				t = (q0 + breadu32(S0, s0b + 8)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = floor(ts)
				p11 = bxor((ts - c) * TWO_32, breadu32(S1, s1b + 8))
				p12 = bxor(mhi + c + breadu32(S0, s0b + 12), breadu32(S1, s1b + 12))
				bwriteu32(S0, wByte + 16, p9); bwriteu32(S0, wByte + 20, p10); local __rb = breadu32(S0, 0); bwriteu32(S0, wByte + 24, p11); bwriteu32(S0, wByte + 28, p12)

				s0b = band(p13, MASK_15B); s1b = band(p14, MASK_15B)
				xh0 = band(p14, MASK_16); xh1 = rshift(p14, 16)
				q0 = p13 * xh0; q1s = (p13 * xh1) * INV_2E16; mhi = floor(q1s)
				t = (q0 + breadu32(S0, s0b)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = floor(ts)
				p13 = bxor((ts - c) * TWO_32, breadu32(S1, s1b))
				p14 = bxor(mhi + c + breadu32(S0, s0b + 4), breadu32(S1, s1b + 4))
				xh0 = band(p16, MASK_16); xh1 = rshift(p16, 16)
				q0 = p15 * xh0; q1s = (p15 * xh1) * INV_2E16; mhi = floor(q1s)
				t = (q0 + breadu32(S0, s0b + 8)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = floor(ts)
				p15 = bxor((ts - c) * TWO_32, breadu32(S1, s1b + 8))
				p16 = bxor(mhi + c + breadu32(S0, s0b + 12), breadu32(S1, s1b + 12))
				bwriteu32(S1, wByte + 16, p13); bwriteu32(S1, wByte + 20, p14); local __rb = breadu32(S1, 0); bwriteu32(S1, wByte + 24, p15); bwriteu32(S1, wByte + 28, p16)

				-- Round 1
				s0b = band(p1, MASK_15B); s1b = band(p2, MASK_15B)
				xh0 = band(p2, MASK_16); xh1 = rshift(p2, 16)
				q0 = p1 * xh0; q1s = (p1 * xh1) * INV_2E16; mhi = floor(q1s)
				t = (q0 + breadu32(S0, s0b)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = floor(ts)
				p1 = bxor((ts - c) * TWO_32, breadu32(S1, s1b))
				p2 = bxor(mhi + c + breadu32(S0, s0b + 4), breadu32(S1, s1b + 4))
				xh0 = band(p4, MASK_16); xh1 = rshift(p4, 16)
				q0 = p3 * xh0; q1s = (p3 * xh1) * INV_2E16; mhi = floor(q1s)
				t = (q0 + breadu32(S0, s0b + 8)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = floor(ts)
				p3 = bxor((ts - c) * TWO_32, breadu32(S1, s1b + 8))
				p4 = bxor(mhi + c + breadu32(S0, s0b + 12), breadu32(S1, s1b + 12))
				bwriteu32(S0, wByte + 32, p1); bwriteu32(S0, wByte + 36, p2); local __rb = breadu32(S0, 0); bwriteu32(S0, wByte + 40, p3); bwriteu32(S0, wByte + 44, p4)

				s0b = band(p5, MASK_15B); s1b = band(p6, MASK_15B)
				xh0 = band(p6, MASK_16); xh1 = rshift(p6, 16)
				q0 = p5 * xh0; q1s = (p5 * xh1) * INV_2E16; mhi = floor(q1s)
				t = (q0 + breadu32(S0, s0b)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = floor(ts)
				p5 = bxor((ts - c) * TWO_32, breadu32(S1, s1b))
				p6 = bxor(mhi + c + breadu32(S0, s0b + 4), breadu32(S1, s1b + 4))
				xh0 = band(p8, MASK_16); xh1 = rshift(p8, 16)
				q0 = p7 * xh0; q1s = (p7 * xh1) * INV_2E16; mhi = floor(q1s)
				t = (q0 + breadu32(S0, s0b + 8)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = floor(ts)
				p7 = bxor((ts - c) * TWO_32, breadu32(S1, s1b + 8))
				p8 = bxor(mhi + c + breadu32(S0, s0b + 12), breadu32(S1, s1b + 12))
				bwriteu32(S1, wByte + 32, p5); bwriteu32(S1, wByte + 36, p6); local __rb = breadu32(S1, 0); bwriteu32(S1, wByte + 40, p7); bwriteu32(S1, wByte + 44, p8)

				s0b = band(p9, MASK_15B); s1b = band(p10, MASK_15B)
				xh0 = band(p10, MASK_16); xh1 = rshift(p10, 16)
				q0 = p9 * xh0; q1s = (p9 * xh1) * INV_2E16; mhi = floor(q1s)
				t = (q0 + breadu32(S0, s0b)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = floor(ts)
				p9 = bxor((ts - c) * TWO_32, breadu32(S1, s1b))
				p10 = bxor(mhi + c + breadu32(S0, s0b + 4), breadu32(S1, s1b + 4))
				xh0 = band(p12, MASK_16); xh1 = rshift(p12, 16)
				q0 = p11 * xh0; q1s = (p11 * xh1) * INV_2E16; mhi = floor(q1s)
				t = (q0 + breadu32(S0, s0b + 8)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = floor(ts)
				p11 = bxor((ts - c) * TWO_32, breadu32(S1, s1b + 8))
				p12 = bxor(mhi + c + breadu32(S0, s0b + 12), breadu32(S1, s1b + 12))

				s0b = band(p13, MASK_15B); s1b = band(p14, MASK_15B)
				xh0 = band(p14, MASK_16); xh1 = rshift(p14, 16)
				q0 = p13 * xh0; q1s = (p13 * xh1) * INV_2E16; mhi = floor(q1s)
				t = (q0 + breadu32(S0, s0b)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = floor(ts)
				p13 = bxor((ts - c) * TWO_32, breadu32(S1, s1b))
				p14 = bxor(mhi + c + breadu32(S0, s0b + 4), breadu32(S1, s1b + 4))
				xh0 = band(p16, MASK_16); xh1 = rshift(p16, 16)
				q0 = p15 * xh0; q1s = (p15 * xh1) * INV_2E16; mhi = floor(q1s)
				t = (q0 + breadu32(S0, s0b + 8)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = floor(ts)
				p15 = bxor((ts - c) * TWO_32, breadu32(S1, s1b + 8))
				p16 = bxor(mhi + c + breadu32(S0, s0b + 12), breadu32(S1, s1b + 12))

				-- Round 2
				s0b = band(p1, MASK_15B); s1b = band(p2, MASK_15B)
				xh0 = band(p2, MASK_16); xh1 = rshift(p2, 16)
				q0 = p1 * xh0; q1s = (p1 * xh1) * INV_2E16; mhi = floor(q1s)
				t = (q0 + breadu32(S0, s0b)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = floor(ts)
				p1 = bxor((ts - c) * TWO_32, breadu32(S1, s1b))
				p2 = bxor(mhi + c + breadu32(S0, s0b + 4), breadu32(S1, s1b + 4))
				xh0 = band(p4, MASK_16); xh1 = rshift(p4, 16)
				q0 = p3 * xh0; q1s = (p3 * xh1) * INV_2E16; mhi = floor(q1s)
				t = (q0 + breadu32(S0, s0b + 8)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = floor(ts)
				p3 = bxor((ts - c) * TWO_32, breadu32(S1, s1b + 8))
				p4 = bxor(mhi + c + breadu32(S0, s0b + 12), breadu32(S1, s1b + 12))
				bwriteu32(S0, wByte + 48, p1); bwriteu32(S0, wByte + 52, p2); local __rb = breadu32(S0, 0); bwriteu32(S0, wByte + 56, p3); bwriteu32(S0, wByte + 60, p4)

				s0b = band(p5, MASK_15B); s1b = band(p6, MASK_15B)
				xh0 = band(p6, MASK_16); xh1 = rshift(p6, 16)
				q0 = p5 * xh0; q1s = (p5 * xh1) * INV_2E16; mhi = floor(q1s)
				t = (q0 + breadu32(S0, s0b)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = floor(ts)
				p5 = bxor((ts - c) * TWO_32, breadu32(S1, s1b))
				p6 = bxor(mhi + c + breadu32(S0, s0b + 4), breadu32(S1, s1b + 4))
				xh0 = band(p8, MASK_16); xh1 = rshift(p8, 16)
				q0 = p7 * xh0; q1s = (p7 * xh1) * INV_2E16; mhi = floor(q1s)
				t = (q0 + breadu32(S0, s0b + 8)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = floor(ts)
				p7 = bxor((ts - c) * TWO_32, breadu32(S1, s1b + 8))
				p8 = bxor(mhi + c + breadu32(S0, s0b + 12), breadu32(S1, s1b + 12))
				bwriteu32(S1, wByte + 48, p5); bwriteu32(S1, wByte + 52, p6); local __rb = breadu32(S1, 0); bwriteu32(S1, wByte + 56, p7); bwriteu32(S1, wByte + 60, p8)

				s0b = band(p9, MASK_15B); s1b = band(p10, MASK_15B)
				xh0 = band(p10, MASK_16); xh1 = rshift(p10, 16)
				q0 = p9 * xh0; q1s = (p9 * xh1) * INV_2E16; mhi = floor(q1s)
				t = (q0 + breadu32(S0, s0b)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = floor(ts)
				p9 = bxor((ts - c) * TWO_32, breadu32(S1, s1b))
				p10 = bxor(mhi + c + breadu32(S0, s0b + 4), breadu32(S1, s1b + 4))
				xh0 = band(p12, MASK_16); xh1 = rshift(p12, 16)
				q0 = p11 * xh0; q1s = (p11 * xh1) * INV_2E16; mhi = floor(q1s)
				t = (q0 + breadu32(S0, s0b + 8)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = floor(ts)
				p11 = bxor((ts - c) * TWO_32, breadu32(S1, s1b + 8))
				p12 = bxor(mhi + c + breadu32(S0, s0b + 12), breadu32(S1, s1b + 12))

				s0b = band(p13, MASK_15B); s1b = band(p14, MASK_15B)
				xh0 = band(p14, MASK_16); xh1 = rshift(p14, 16)
				q0 = p13 * xh0; q1s = (p13 * xh1) * INV_2E16; mhi = floor(q1s)
				t = (q0 + breadu32(S0, s0b)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = floor(ts)
				p13 = bxor((ts - c) * TWO_32, breadu32(S1, s1b))
				p14 = bxor(mhi + c + breadu32(S0, s0b + 4), breadu32(S1, s1b + 4))
				xh0 = band(p16, MASK_16); xh1 = rshift(p16, 16)
				q0 = p15 * xh0; q1s = (p15 * xh1) * INV_2E16; mhi = floor(q1s)
				t = (q0 + breadu32(S0, s0b + 8)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = floor(ts)
				p15 = bxor((ts - c) * TWO_32, breadu32(S1, s1b + 8))
				p16 = bxor(mhi + c + breadu32(S0, s0b + 12), breadu32(S1, s1b + 12))

				S0, S1, S2 = S2, S0, S1
				wByte = band(wByte + 64, S_MASK)
				if blk < 63 then
					bwriteu32(X, bo,      p1);  bwriteu32(X, bo + 4,  p2); local __rb = breadu32(X, 0)
					bwriteu32(X, bo + 8,  p3);  bwriteu32(X, bo + 12, p4); local __rb = breadu32(X, 0)
					bwriteu32(X, bo + 16, p5); local __rb = breadu32(X, 0);  bwriteu32(X, bo + 20, p6)
					bwriteu32(X, bo + 24, p7); local __rb = breadu32(X, 0);  bwriteu32(X, bo + 28, p8); local __rb = breadu32(X, 0)
					bwriteu32(X, bo + 32, p9);  bwriteu32(X, bo + 36, p10); local __rb = breadu32(X, 0)
					bwriteu32(X, bo + 40, p11); local __rb = breadu32(X, 0); bwriteu32(X, bo + 44, p12)
					bwriteu32(X, bo + 48, p13); local __rb = breadu32(X, 0); bwriteu32(X, bo + 52, p14); local __rb = breadu32(X, 0)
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

			p1  = band(p1  + x0,  MASK_32); p2  = band(p2  + x5,  MASK_32)
			p3  = band(p3  + x10, MASK_32); p4  = band(p4  + x15, MASK_32)
			p5  = band(p5  + x4,  MASK_32); p6  = band(p6  + x9,  MASK_32)
			p7  = band(p7  + x14, MASK_32); p8  = band(p8  + x3,  MASK_32)
			p9  = band(p9  + x8,  MASK_32); p10 = band(p10 + x13, MASK_32)
			p11 = band(p11 + x2,  MASK_32); p12 = band(p12 + x7,  MASK_32)
			p13 = band(p13 + x12, MASK_32); p14 = band(p14 + x1,  MASK_32)
			p15 = band(p15 + x6,  MASK_32); p16 = band(p16 + x11, MASK_32)
			bwriteu32(X, 4032,  p1);  bwriteu32(X, 4036,  p2); local __rb = breadu32(X, 0)
			bwriteu32(X, 4040,  p3);  bwriteu32(X, 4044,  p4); local __rb = breadu32(X, 0)
			bwriteu32(X, 4048,  p5); local __rb = breadu32(X, 0);  bwriteu32(X, 4052,  p6)
			bwriteu32(X, 4056,  p7); local __rb = breadu32(X, 0);  bwriteu32(X, 4060,  p8); local __rb = breadu32(X, 0)
			bwriteu32(X, 4064,  p9);  bwriteu32(X, 4068,  p10); local __rb = breadu32(X, 0)
			bwriteu32(X, 4072, p11); local __rb = breadu32(X, 0); bwriteu32(X, 4076, p12)
			bwriteu32(X, 4080, p13); local __rb = breadu32(X, 0); bwriteu32(X, 4084, p14); local __rb = breadu32(X, 0)
			bwriteu32(X, 4088, p15); bwriteu32(X, 4092, p16)
		end
	end

	if stepEnd == 683 then
		return runPhase4FinalStep683(V, X, S0, S1, S2, wByte)
	end
	return S0, S1, S2, wByte
end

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
		for i = 1, 4 do tBytes[28 + i] = raw[i] end
	elseif raw and #raw == 8 then
		for i = 1, 8 do tBytes[24 + i] = raw[i] end
	elseif raw and #raw == 32 then
		for i = 1, 32 do tBytes[i] = raw[i] end
	else
		tBytes[29] = 0xFF; tBytes[30] = 0xFF; tBytes[31] = 0x0F; tBytes[32] = 0x00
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
	for i = 8, 1, -1 do
		local hw = bswap32(H[i])
		local tw = targetWords[i]
		if hw < tw then
			return true
		elseif hw > tw then
			return false
		end
	end
	return true
end

local function digestWordsToHex(H: { number }): string
	return format("%08x%08x%08x%08x%08x%08x%08x%08x", H[1], H[2], H[3], H[4], H[5], H[6], H[7], H[8])
end

local function permuteB128ToX1(B: buffer, X1: buffer)
	for k = 0, 1 do
		local kb = k * 64
		bwriteu32(X1, kb,      breadu32(B, kb));      bwriteu32(X1, kb + 4,  breadu32(B, kb + 20)); local __rb = breadu32(X1, 0)
		bwriteu32(X1, kb + 8,  breadu32(B, kb + 40)); bwriteu32(X1, kb + 12, breadu32(B, kb + 60)); local __rb = breadu32(X1, 0)
		bwriteu32(X1, kb + 16, breadu32(B, kb + 16)); local __rb = breadu32(X1, 0); bwriteu32(X1, kb + 20, breadu32(B, kb + 36))
		bwriteu32(X1, kb + 24, breadu32(B, kb + 56)); local __rb = breadu32(X1, 0); bwriteu32(X1, kb + 28, breadu32(B, kb + 12)); local __rb = breadu32(X1, 0)
		bwriteu32(X1, kb + 32, breadu32(B, kb + 32)); bwriteu32(X1, kb + 36, breadu32(B, kb + 52)); local __rb = breadu32(X1, 0)
		bwriteu32(X1, kb + 40, breadu32(B, kb + 8)); local __rb = breadu32(X1, 0);  bwriteu32(X1, kb + 44, breadu32(B, kb + 28))
		bwriteu32(X1, kb + 48, breadu32(B, kb + 48)); local __rb = breadu32(X1, 0); bwriteu32(X1, kb + 52, breadu32(B, kb + 4)); local __rb = breadu32(X1, 0)
		bwriteu32(X1, kb + 56, breadu32(B, kb + 24)); bwriteu32(X1, kb + 60, breadu32(B, kb + 44))
	end
end

local function readBlock63KeyWords(X: buffer, WBuf: buffer)
	bwriteu32(WBuf, 0,  bxor(bswap32(breadu32(X, 4032)),  0x36363636))
	bwriteu32(WBuf, 4,  bxor(bswap32(breadu32(X, 4084)), 0x36363636)); local __rb = breadu32(WBuf, 0)
	bwriteu32(WBuf, 8,  bxor(bswap32(breadu32(X, 4072)), 0x36363636))
	bwriteu32(WBuf, 12, bxor(bswap32(breadu32(X, 4060)),  0x36363636)); local __rb = breadu32(WBuf, 0)
	bwriteu32(WBuf, 16, bxor(bswap32(breadu32(X, 4048)),  0x36363636)); local __rb = breadu32(WBuf, 0)
	bwriteu32(WBuf, 20, bxor(bswap32(breadu32(X, 4036)),  0x36363636))
	bwriteu32(WBuf, 24, bxor(bswap32(breadu32(X, 4088)), 0x36363636)); local __rb = breadu32(WBuf, 0)
	bwriteu32(WBuf, 28, bxor(bswap32(breadu32(X, 4076)), 0x36363636)); local __rb = breadu32(WBuf, 0)
	bwriteu32(WBuf, 32, bxor(bswap32(breadu32(X, 4064)),  0x36363636))
	bwriteu32(WBuf, 36, bxor(bswap32(breadu32(X, 4052)),  0x36363636)); local __rb = breadu32(WBuf, 0)
	bwriteu32(WBuf, 40, bxor(bswap32(breadu32(X, 4040)),  0x36363636)); local __rb = breadu32(WBuf, 0)
	bwriteu32(WBuf, 44, bxor(bswap32(breadu32(X, 4092)), 0x36363636))
	bwriteu32(WBuf, 48, bxor(bswap32(breadu32(X, 4080)), 0x36363636)); local __rb = breadu32(WBuf, 0)
	bwriteu32(WBuf, 52, bxor(bswap32(breadu32(X, 4068)),  0x36363636)); local __rb = breadu32(WBuf, 0)
	bwriteu32(WBuf, 56, bxor(bswap32(breadu32(X, 4056)),  0x36363636))
	bwriteu32(WBuf, 60, bxor(bswap32(breadu32(X, 4044)),  0x36363636))
end

local function xorKey64IpadToOpad(WBuf: buffer)
	for bo = 0, 60, 4 do
		bwriteu32(WBuf, bo, bxor(breadu32(WBuf, bo), 0x6a6a6a6a))
	end
end

export type WorkerBuffers = {
	ypV: buffer,
	ypS0: buffer,
	ypS1: buffer,
	ypS2: buffer,
	ypB: buffer,
	ypX: buffer,
	ypX1: buffer,
}

-- Shared Engine Factory (used by BOTH Single-Core Mode and Parallel Actor Mode!)
local function createEngine(
	onShareFound: (string, string, string) -> (),
	preBuffers: WorkerBuffers?,
	initSecPerStep: number?,
	initSecPerSalsa: number?,
	useUnrolledKernel: boolean?,
	maxBatchCap: number?,
	recordLastDigest: boolean?
)
	local ypV  = preBuffers and preBuffers.ypV  or bcreate(8388608 + 16)
	local ypS0 = preBuffers and preBuffers.ypS0 or bcreate(32768 + 16)
	local ypS1 = preBuffers and preBuffers.ypS1 or bcreate(32768 + 16)
	local ypS2 = preBuffers and preBuffers.ypS2 or bcreate(32768 + 16)
	local curS0, curS1, curS2 = ypS0, ypS1, ypS2
	local ypB  = preBuffers and preBuffers.ypB  or bcreate(128 + 16)
	local ypX  = preBuffers and preBuffers.ypX  or bcreate(4096 + 16)
	local ypX1 = preBuffers and preBuffers.ypX1 or bcreate(128 + 16)

	local ypHdrWords = table.create(20, 0)
	local ypHdrMidstate = table.create(8, 0)
	local ypIpadMid = table.create(8, 0)
	local ypOpadMid = table.create(8, 0)
	local ypKeyWords = table.create(8, 0)
	local ypWBuf = bcreate(256)
	local ypWInner = bcreate(256)
	bwriteu32(ypWInner, 4, 0x80000000)
	bwriteu32(ypWInner, 60, 544)
	local ypWOuter = bcreate(256)
	bwriteu32(ypWOuter, 32, 0x80000000)
	bwriteu32(ypWOuter, 60, 768)

	local ypHmacH = table.create(8, 0)
	local ypHmacH2 = table.create(8, 0)
	local ypShaH = table.create(8, 0)
	local targetWords = buildTargetWordsLE("")

	local activeJobId = ""
	local lastDigestHex = ""
	local keepDigestHex = (recordLastDigest == true)
	local ypPhase = 0
	local ypStep = 0
	local ypWrapPow2 = 1
	local ypWrapMask = 0
	local wByte = 0
	local ypB0, ypB1, ypB2, ypB3 = 0, 0, 0, 0

	local secPerYpStep = initSecPerStep or 0.00140
	local secPerYpSalsa = initSecPerSalsa or 0.000012
	local kernelUnrolled = (useUnrolledKernel == true)
	local batchCap = clamp(maxBatchCap or 512, 128, 1024)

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
			ypHdrWords[wi] = bor(
				bor(lshift(headerBytes[o], 24), lshift(headerBytes[o + 1], 16)),
				bor(lshift(headerBytes[o + 2], 8), headerBytes[o + 3])
			)
		end
		for i = 1, 8 do ypHdrMidstate[i] = IV_SHA256[i] end
		sha256CompressHdrFirst(ypHdrMidstate, ypHdrWords, ypWBuf)
		ypPhase = 0
		ypStep = 0
	end

	local function beginNonce(curNonce: number)
		ypB0 = band(curNonce, 0xFF)
		ypB1 = band(rshift(curNonce, 8), 0xFF)
		ypB2 = band(rshift(curNonce, 16), 0xFF)
		ypB3 = band(rshift(curNonce, 24), 0xFF)
		local nonceBE = bswap32(curNonce)
		for i = 1, 8 do ypShaH[i] = ypHdrMidstate[i] end
		bwriteu32(ypWBuf, 0, ypHdrWords[17])
		bwriteu32(ypWBuf, 4, ypHdrWords[18]); local __rb = breadu32(ypWBuf, 0)
		bwriteu32(ypWBuf, 8, ypHdrWords[19])
		bwriteu32(ypWBuf, 12, nonceBE); local __rb = breadu32(ypWBuf, 0)
		bwriteu32(ypWBuf, 16, 0x80000000)
		for bo = 20, 56, 4 do bwriteu32(ypWBuf, bo, 0) end
		bwriteu32(ypWBuf, 60, 640)
		sha256CompressWordsBuf(ypShaH, ypWBuf)

		for i = 1, 8 do
			ypIpadMid[i] = IV_SHA256[i]
			bwriteu32(ypWBuf, (i - 1) * 4, bxor(ypShaH[i], 0x36363636))
		end
		for bo = 32, 60, 4 do bwriteu32(ypWBuf, bo, 0x36363636) end
		sha256CompressWordsBuf(ypIpadMid, ypWBuf)

		for i = 1, 8 do
			ypOpadMid[i] = IV_SHA256[i]
			bwriteu32(ypWBuf, (i - 1) * 4, bxor(ypShaH[i], 0x5c5c5c5c))
		end
		for bo = 32, 60, 4 do bwriteu32(ypWBuf, bo, 0x5c5c5c5c) end
		sha256CompressWordsBuf(ypOpadMid, ypWBuf)

		ypStep = 1
		ypPhase = 1
	end

	local function finishNonce(): boolean
		readBlock63KeyWords(ypX, ypWBuf)
		for i = 1, 8 do ypHmacH[i] = IV_SHA256[i] end
		sha256CompressWordsBuf(ypHmacH, ypWBuf)

		for i = 1, 8 do bwriteu32(ypWOuter, (i - 1) * 4, ypKeyWords[i]) end
		sha256CompressWordsBuf(ypHmacH, ypWOuter)

		xorKey64IpadToOpad(ypWBuf)
		for i = 1, 8 do ypHmacH2[i] = IV_SHA256[i] end
		sha256CompressWordsBuf(ypHmacH2, ypWBuf)

		for i = 1, 8 do bwriteu32(ypWOuter, (i - 1) * 4, ypHmacH[i]) end
		sha256CompressWordsBuf(ypHmacH2, ypWOuter)

		curS0, curS1, curS2 = ypS0, ypS1, ypS2
		ypPhase = 0
		if keepDigestHex then
			lastDigestHex = digestWordsToHex(ypHmacH2)
		end
		if hashMeetsTargetLE(ypHmacH2, targetWords) then
			local hexRes = keepDigestHex and lastDigestHex or digestWordsToHex(ypHmacH2)
			onShareFound(activeJobId, format("%02x%02x%02x%02x", ypB0, ypB1, ypB2, ypB3), hexRes)
			return true
		end
		return false
	end

	local function runSlice(
		sliceBudgetSec: number,
		nonce: number,
		nonceEnd: number,
		nonceStride: number,
		stopOnNonceBoundary: () -> boolean,
		keepAliveFn: () -> boolean,
		breakOnHit: boolean?
	): (number, number, number, boolean, boolean)
		local nowT = clock()
		local deadline = nowT + sliceBudgetSec
		local sliceCount = 0
		local sliceSteps = 0
		local stepWorkDone = 0
		local salsaWorkDone = 0
		local tStepPhase = 0
		local tSalsaPhase = 0
		local exhausted = false
		local hitShare = false

		while keepAliveFn() do
			local remSec = deadline - nowT
			if remSec <= 0 then
				break
			end
			if (sliceSteps > 0 or sliceCount > 0) and remSec <= (secPerYpStep * 0.35) then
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
				while ypStep <= 4 do
					local blkIdx = ypStep
					for i = 1, 8 do ypHmacH[i] = ypIpadMid[i] end
					bwriteu32(ypWInner, 0, blkIdx)
					sha256CompressWordsBuf(ypHmacH, ypWInner)
					for i = 1, 8 do
						ypHmacH2[i] = ypOpadMid[i]
						bwriteu32(ypWOuter, (i - 1) * 4, ypHmacH[i])
					end
					sha256CompressWordsBuf(ypHmacH2, ypWOuter)
					if blkIdx == 1 then
						for i = 1, 8 do ypKeyWords[i] = ypHmacH2[i] end
					end
					local bOff = (blkIdx - 1) * 32
					for i = 1, 8 do
						bwriteu32(ypB, bOff + (i - 1) * 4, bswap32(ypHmacH2[i]))
					end
					sliceSteps = sliceSteps + 1
					ypStep = blkIdx + 1
				end
				permuteB128ToX1(ypB, ypX1)
				curS0, curS1, curS2 = ypS0, ypS1, ypS2
				ypStep = 0; ypWrapPow2 = 1; ypWrapMask = 0; ypPhase = 2
				nowT = clock()
			elseif ypPhase == 2 then
				local safeS = clamp(floor((remSec * 0.94) / max(secPerYpSalsa, 1e-6)), 2, 768)
				local sStepEnd = min(767, ypStep + safeS - 1)
				local ts0 = nowT
				ypWrapPow2, ypWrapMask = runPhase2Slice(ypS0, ypS1, ypS2, ypX1, ypStep, sStepEnd, ypWrapPow2, ypWrapMask)
				local ts1 = clock()
				tSalsaPhase = tSalsaPhase + (ts1 - ts0)
				local doneS = (sStepEnd - ypStep + 1)
				sliceSteps = sliceSteps + doneS * 0.1
				salsaWorkDone = salsaWorkDone + doneS
				ypStep = sStepEnd + 1
				if ypStep >= 768 then
					bcopy(ypX, 0, ypX1, 0, 128)
					curS0, curS1, curS2, wByte = ypS0, ypS1, ypS2, 0
					for k = 1, 31 do
						local dstB = k * 128
						bcopy(ypX, dstB, ypX, dstB - 128, 128)
						curS0, curS1, curS2, wByte = ypBlockmixPwxform10_r1(ypX, dstB, curS0, curS1, curS2, wByte)
					end
					ypStep = 0; ypWrapPow2 = 1; ypWrapMask = 0; ypPhase = 3
					nowT = clock()
				else
					nowT = ts1
				end
			elseif ypPhase == 3 then
				local safeN = clamp(floor((remSec * 0.94) / max(secPerYpStep, 1e-6)), 1, batchCap)
				local stepEnd = min(2047, ypStep + safeN - 1)
				local tp0 = nowT
				if kernelUnrolled then
					ypWrapPow2, ypWrapMask, curS0, curS1, curS2, wByte = runPhase3SliceUnroll(
						ypV, ypX, curS0, curS1, curS2, ypStep, stepEnd, ypWrapPow2, ypWrapMask, wByte
					)
				else
					ypWrapPow2, ypWrapMask, curS0, curS1, curS2, wByte = runPhase3SliceLoop(
						ypV, ypX, curS0, curS1, curS2, ypStep, stepEnd, ypWrapPow2, ypWrapMask, wByte
					)
				end
				local tp1 = clock()
				tStepPhase = tStepPhase + (tp1 - tp0)
				nowT = tp1
				local doneN = (stepEnd - ypStep + 1)
				sliceSteps = sliceSteps + doneN
				stepWorkDone = stepWorkDone + doneN
				ypStep = stepEnd + 1
				if ypStep >= 2048 then ypStep = 0; ypPhase = 4 end
			elseif ypPhase == 4 then
				local safeN = clamp(floor((remSec * 0.94) / max(secPerYpStep, 1e-6)), 1, batchCap)
				local stepEnd = min(683, ypStep + safeN - 1)
				local tp0 = nowT
				if kernelUnrolled then
					curS0, curS1, curS2, wByte = runPhase4SliceUnroll(ypV, ypX, curS0, curS1, curS2, ypStep, stepEnd, wByte)
				else
					curS0, curS1, curS2, wByte = runPhase4SliceLoop(ypV, ypX, curS0, curS1, curS2, ypStep, stepEnd, wByte)
				end
				local tp1 = clock()
				tStepPhase = tStepPhase + (tp1 - tp0)
				local doneN = (stepEnd - ypStep + 1)
				sliceSteps = sliceSteps + doneN
				stepWorkDone = stepWorkDone + doneN
				ypStep = stepEnd + 1
				if ypStep >= 684 then
					local found = finishNonce()
					sliceCount = sliceCount + 1
					if found and breakOnHit then
						hitShare = true
						break
					end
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

		return nonce, sliceCount, sliceSteps, exhausted, hitShare
	end

	local function initBenchScratch(saltSeed: number)
		for i = 0, 1023 do
			bwriteu32(ypX, i * 4, bxor(0x517cc1b7 + i * 0x27d4eb2f, saltSeed * 0x9e3779b9))
		end
		for i = 0, 2047 do
			bcopy(ypV, i * 4096, ypX, 0, 4096)
		end
		for i = 0, 8191 do
			bwriteu32(ypS0, i * 4, bxor(0x9e3779b9 + i * 0x85ebca6b, saltSeed))
			bwriteu32(ypS1, i * 4, bxor(0xc2b2ae35 + i * 0x27d4eb2f, saltSeed)); local __rb = breadu32(ypS2, 0)
			bwriteu32(ypS2, i * 4, bxor(0x165667b1 + i * 0x9e3779b9, saltSeed))
		end
		curS0, curS1, curS2 = ypS0, ypS1, ypS2
	end

	local function runBenchPhase3(stepStart: number, stepEnd: number, pow2: number, mask: number, wb: number, unroll: boolean)
		if unroll then
			pow2, mask, curS0, curS1, curS2, wb = runPhase3SliceUnroll(ypV, ypX, curS0, curS1, curS2, stepStart, stepEnd, pow2, mask, wb)
		else
			pow2, mask, curS0, curS1, curS2, wb = runPhase3SliceLoop(ypV, ypX, curS0, curS1, curS2, stepStart, stepEnd, pow2, mask, wb)
		end
		return pow2, mask, wb
	end

	local function resetBenchS()
		curS0, curS1, curS2 = ypS0, ypS1, ypS2
	end

	local function releaseBuffers()
		ypV = nil :: any
		ypS0 = nil :: any
		ypS1 = nil :: any
		ypS2 = nil :: any
		curS0 = nil :: any
		curS1 = nil :: any
		curS2 = nil :: any
		ypB = nil :: any
		ypX = nil :: any
		ypX1 = nil :: any
	end

	return {
		prepareJob = prepareJob,
		runSlice = runSlice,
		setKernelUnrolled = function(u: boolean)
			kernelUnrolled = u
		end,
		setBatchCap = function(cap: number)
			batchCap = clamp(cap, 128, 1024)
		end,
		getSecPerStep = function(): number
			return secPerYpStep
		end,
		setSecPerStep = function(v: number)
			secPerYpStep = v
		end,
		getLastDigestHex = function(): string
			return lastDigestHex
		end,
		getPhase = function(): number
			return ypPhase
		end,
		resetPhase = function()
			ypPhase = 0
			ypStep = 0
		end,
		initBenchScratch = initBenchScratch,
		runBenchPhase3 = runBenchPhase3,
		resetBenchS = resetBenchS,
		releaseBuffers = releaseBuffers,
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
		nil,
		tonumber(st.initSecPerStep) or 0.00140,
		tonumber(st.initSecPerSalsa) or 0.000012,
		(tonumber(st.kernelMode) or 0) == 1,
		tonumber(st.maxBatchSteps) or 512,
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
	local cChunkSize = 64
	local cJobId = ""
	local cBlob = ""
	local cTarget = ""

	local activeJobVer = -1
	local activeLeaseId = -1
	local activeBlob = ""
	local activeJobId = ""
	local cachedSlotIdx = 0
	local slotStr = "0"
	local nonce = 1
	local nonceEnd = 0
	local skipLeft = 0
	local exhaustedSentLease = -1

	local localTotalHashes = 0
	local localTotalSteps10 = 0
	local lastTelemetryFlush = clock()

	local benchInitDone = false
	local benchStep = 2
	local benchPow2 = 2
	local benchMask = 1
	local benchWByte = 0
	local lastBenchGen = -1

	local conn: RBXScriptConnection? = nil

	local function refreshEpochs()
		local ctrlEpoch = tonumber(st.ctrlEpoch) or 0
		if ctrlEpoch ~= cachedCtrlEpoch then
			cachedCtrlEpoch = ctrlEpoch
			cActive = tonumber(st.active) or 0
			cActiveWorkers = tonumber(st.activeWorkers) or 1
			cSliceBudgetSec = tonumber(st.sliceBudgetSec) or 0
			cFrameSkip = tonumber(st.frameSkip) or 0
			engine.setKernelUnrolled((tonumber(st.kernelMode) or 0) == 1)
			engine.setBatchCap(tonumber(st.maxBatchSteps) or 512)
		end
		local jobEpoch = tonumber(st.jobEpoch) or 0
		if jobEpoch ~= cachedJobEpoch then
			cachedJobEpoch = jobEpoch
			cJobVer = tonumber(st.jobVer) or 0
			cLeaseId = tonumber(st.leaseId) or 0
			cCleanJobs = (tonumber(st.cleanJobs) or 1) ~= 0
			cNonceEnd = tonumber(st.nonceEnd) or 0
			cChunkSize = max(1, tonumber(st.chunkSize) or 64)
			cJobId = tostring(st.jobId or "")
			cBlob = tostring(st.blob or "")
			cTarget = tostring(st.target or "")
		end
	end

	local function syncJobAndClaimNonce(): boolean
		if cJobVer ~= activeJobVer or cLeaseId ~= activeLeaseId then
			if cBlob == "" then
				return false
			end
			if cJobVer ~= activeJobVer or cBlob ~= activeBlob then
				engine.prepareJob(cJobId, cBlob, cTarget)
				activeJobId = cJobId
				activeBlob = cBlob
			end
			activeJobVer = cJobVer
			activeLeaseId = cLeaseId
			nonce = 1
			nonceEnd = 0
			engine.resetPhase()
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
			st["s_" .. slotStr] = localTotalSteps10
			lastTelemetryFlush = now
		end
	end

	local function shutdownWorker()
		if conn then
			conn:Disconnect()
			conn = nil
		end
		engine.releaseBuffers()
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
			if not benchInitDone then
				benchInitDone = true
				engine.initBenchScratch(cachedSlotIdx)
			end
			local bGen = tonumber(st.benchGen) or 0
			if bGen ~= lastBenchGen then
				lastBenchGen = bGen
				benchStep = 2
				benchPow2 = 2
				benchMask = 1
				benchWByte = 0
				engine.resetBenchS()
			end
			local bSlice = tonumber(st.benchSliceSec) or 0.0045
			local bUnroll = (tonumber(st.kernelMode) or 0) == 1
			local bStart = clock()
			local bNow = bStart
			local bDeadline = bStart + bSlice
			local doneSteps = 0
			local sps = engine.getSecPerStep()
			while bNow < bDeadline do
				local rem = bDeadline - bNow
				local safeN = clamp(floor((rem * 0.94) / max(sps, 1e-6)), 1, 256)
				local stepEnd = min(2047, benchStep + safeN - 1)
				local t0 = bNow
				benchPow2, benchMask, benchWByte = engine.runBenchPhase3(benchStep, stepEnd, benchPow2, benchMask, benchWByte, bUnroll)
				local t1 = clock()
				local nSteps = stepEnd - benchStep + 1
				doneSteps = doneSteps + nSteps
				if nSteps > 0 and (t1 - t0) > 0 then
					sps = (sps * 0.7) + (((t1 - t0) / nSteps) * 0.3)
					engine.setSecPerStep(sps)
				end
				benchStep = stepEnd + 1
				if benchStep >= 2048 then
					benchStep = 2
					benchPow2 = 2
					benchMask = 1
					benchWByte = 0
					engine.resetBenchS()
				end
				bNow = t1
			end
			local bsKey = "bs_" .. slotStr
			local btKey = "bt_" .. slotStr
			st[bsKey] = (tonumber(st[bsKey]) or 0) + doneSteps
			st[btKey] = (tonumber(st[btKey]) or 0) + (bNow - bStart)
			return
		end

		refreshEpochs()

		if cActive ~= 1 then
			if cActive == -1 then
				engine.resetPhase()
			end
			return
		end
		if engine.getPhase() == 0 and cachedSlotIdx > cActiveWorkers then
			return
		end
		if cSliceBudgetSec <= 0 then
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

		if (cJobVer ~= activeJobVer or cLeaseId ~= activeLeaseId) and not (engine.getPhase() > 0 and not cCleanJobs and activeJobId ~= "") then
			if cachedSlotIdx > cActiveWorkers then
				engine.resetPhase()
				return
			end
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
		local nextNonce, sliceHashes, sliceSteps, exhausted = engine.runSlice(
			cSliceBudgetSec,
			nonce,
			nonceEnd,
			1,
			stopOnBoundary,
			keepAliveActor,
			true
		)
		nonce = nextNonce
		if exhausted or (cJobVer == activeJobVer and cLeaseId == activeLeaseId and nonce > nonceEnd and not syncJobAndClaimNonce()) then
			exhausted = true
		end

		localTotalHashes = localTotalHashes + sliceHashes
		localTotalSteps10 = localTotalSteps10 + round(sliceSteps * 10)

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
	local ypV  = bcreate(8388608 + 16)
	local ypS0 = bcreate(32768 + 16)
	local ypS1 = bcreate(32768 + 16)
	local ypS2 = bcreate(32768 + 16)
	local ypB  = bcreate(128 + 16)
	local ypX  = bcreate(4096 + 16)
	local ypX1 = bcreate(128 + 16)

	for i = 0, 31 do
		bwriteu32(ypX1, i * 4, bxor(0x9e3779b9 + i * 0x85ebca6b, lshift(i + 1, 16)))
	end
	for i = 0, 1023 do
		bwriteu32(ypX, i * 4, bxor(0x517cc1b7 + i * 0x27d4eb2f, lshift(i + 7, 13)))
	end
	for i = 0, 8191 do
		bwriteu32(ypS0, i * 4, bxor(0x9e3779b9 + i * 0x85ebca6b, 1))
		bwriteu32(ypS1, i * 4, bxor(0xc2b2ae35 + i * 0x27d4eb2f, 2)); local __rb = breadu32(ypS2, 0)
		bwriteu32(ypS2, i * 4, bxor(0x165667b1 + i * 0x9e3779b9, 3))
	end

	local probeH = table.create(8, 0)
	for i = 1, 8 do probeH[i] = IV_SHA256[i] end
	local probeW = bcreate(256)
	for i = 0, 15 do bwriteu32(probeW, i * 4, 0x12345670 + i) end
	local tSha0 = clock()
	for _ = 1, 32 do
		sha256CompressWordsBuf(probeH, probeW)
	end
	local secPerShaBlock = max(clock() - tSha0, 1e-6) / 32

	local tSalsa0 = clock()
	local _, _ = runPhase2Slice(ypS0, ypS1, ypS2, ypX1, 0, 63, 1, 0)
	local secPerSalsa = max(clock() - tSalsa0, 1e-6) / 64

	local pS0, pS1, pS2, pWByte = ypS0, ypS1, ypS2, 0
	for _ = 1, 31 do
		pS0, pS1, pS2, pWByte = ypBlockmixPwxform10_r1(ypX, 0, pS0, pS1, pS2, pWByte)
	end
	for slot = 0, 2047 do
		bcopy(ypV, slot * 4096, ypX, 0, 4096)
	end

	local pow2, mask = 1, 0
	local tGuard0 = clock()
	pow2, mask, pS0, pS1, pS2, pWByte = runPhase3SliceLoop(ypV, ypX, pS0, pS1, pS2, 0, 5, pow2, mask, pWByte)
	local estP3 = max(clock() - tGuard0, 1e-6) / 6

	if isActiveFn() then RunService.Heartbeat:Wait() end
	local stepsAB = clamp(floor(0.0028 / max(estP3, 1e-6)), 4, 64)
	local tUnrWarm0 = clock()
	pow2, mask, pS0, pS1, pS2, pWByte = runPhase3SliceUnroll(ypV, ypX, pS0, pS1, pS2, 6, 9, pow2, mask, pWByte)
	local _ = tUnrWarm0

	if isActiveFn() then RunService.Heartbeat:Wait() end
	local curS = 10
	local tLoop0 = clock()
	pow2, mask, pS0, pS1, pS2, pWByte = runPhase3SliceLoop(ypV, ypX, pS0, pS1, pS2, curS, curS + stepsAB - 1, pow2, mask, pWByte)
	local tLoop1 = clock()
	curS = curS + stepsAB

	if isActiveFn() then RunService.Heartbeat:Wait() end
	local tUnroll0 = clock()
	pow2, mask, pS0, pS1, pS2, pWByte = runPhase3SliceUnroll(ypV, ypX, pS0, pS1, pS2, curS, curS + stepsAB - 1, pow2, mask, pWByte)
	local tUnroll1 = clock()
	curS = curS + stepsAB

	local secPerPhase3Loop = max(tLoop1 - tLoop0, 1e-6) / stepsAB
	local secPerPhase3Unroll = max(tUnroll1 - tUnroll0, 1e-6) / stepsAB
	local selectedKernel = (secPerPhase3Unroll < secPerPhase3Loop * 0.98) and "unrolled" or "looped"
	local secPerPhase3 = (selectedKernel == "unrolled") and secPerPhase3Unroll or secPerPhase3Loop

	if isActiveFn() then RunService.Heartbeat:Wait() end
	local steps4 = clamp(floor(0.0032 / max(secPerPhase3 * 1.25, 1e-6)), 4, 64)
	local tP4_0 = clock()
	if selectedKernel == "unrolled" then
		pS0, pS1, pS2, pWByte = runPhase4SliceUnroll(ypV, ypX, pS0, pS1, pS2, 0, steps4 - 1, pWByte)
	else
		pS0, pS1, pS2, pWByte = runPhase4SliceLoop(ypV, ypX, pS0, pS1, pS2, 0, steps4 - 1, pWByte)
	end
	local secPerPhase4 = max(clock() - tP4_0, 1e-6) / steps4

	local secPerStep = secPerPhase3 * (2048 / 2732) + secPerPhase4 * (684 / 2732)
	local estHashTimeSec = (15 * secPerShaBlock) + (768 * secPerSalsa) + (2732 * secPerStep)
	local singleCoreHps = 1.0 / max(estHashTimeSec, 1e-6)
	local exactStepWeight = max(100, estHashTimeSec / max(secPerStep, 1e-9))
	local nativeLikely = (secPerStep < 0.00072)
	local maxBatchSteps = (secPerStep <= 0.000140) and 512 or ((secPerStep <= 0.000400) and 256 or 128)

	local buffers: WorkerBuffers = {
		ypV = ypV, ypS0 = ypS0, ypS1 = ypS1, ypS2 = ypS2, ypB = ypB, ypX = ypX, ypX1 = ypX1,
	}

	local katPassed = false
	if estHashTimeSec <= 3.50 and isActiveFn() then
		local katMaxFrames = clamp(math.ceil((estHashTimeSec * 2.0) / max(benchBudgetSec, 0.002)) + 20, 200, 900)
		local katEngine = createEngine(function() end, buffers, secPerStep, secPerSalsa, (selectedKernel == "unrolled"), maxBatchSteps, true)
		katEngine.prepareJob("KAT", KAT_HEADER_HEX, "00000000")
		local katNonce = 0x4f4e4d4c
		local katCpu = 0
		for _ = 1, katMaxFrames do
			if not isActiveFn() then break end
			local ts0 = clock()
			local nextN, doneCount = katEngine.runSlice(benchBudgetSec, katNonce, 0x4f4e4d4c, 1, function() return false end, isActiveFn, false)
			katCpu = katCpu + (clock() - ts0)
			katNonce = nextN
			if doneCount > 0 then break end
			RunService.Heartbeat:Wait()
		end
		if katEngine.getLastDigestHex() == KAT_EXPECTED_HEX then
			katPassed = true
			if katCpu > 0.001 then
				singleCoreHps = 1.0 / katCpu
				secPerStep = katCpu / exactStepWeight
			end
		elseif selectedKernel == "unrolled" then
			selectedKernel = "looped"
			secPerPhase3 = secPerPhase3Loop
			katEngine.setKernelUnrolled(false)
			katEngine.prepareJob("KAT2", KAT_HEADER_HEX, "00000000")
			katNonce = 0x4f4e4d4c
			local katCpu2 = 0
			for _ = 1, katMaxFrames + 80 do
				if not isActiveFn() then break end
				local ts0 = clock()
				local nextN, doneCount = katEngine.runSlice(benchBudgetSec, katNonce, 0x4f4e4d4c, 1, function() return false end, isActiveFn, false)
				katCpu2 = katCpu2 + (clock() - ts0)
				katNonce = nextN
				if doneCount > 0 then break end
				RunService.Heartbeat:Wait()
			end
			if katEngine.getLastDigestHex() == KAT_EXPECTED_HEX then
				katPassed = true
				if katCpu2 > 0.001 then
					singleCoreHps = 1.0 / katCpu2
					secPerStep = katCpu2 / exactStepWeight
				end
			end
		end
	elseif isActiveFn() then
		katPassed = true
	end

	return {
		secPerShaBlock = secPerShaBlock,
		secPerSalsa = secPerSalsa,
		secPerPhase3 = secPerPhase3,
		secPerPhase4 = secPerPhase4,
		secPerStep = secPerStep,
		exactStepWeight = exactStepWeight,
		singleCoreHps = singleCoreHps,
		selectedKernel = selectedKernel,
		katPassed = katPassed,
		nativeLikely = nativeLikely,
		maxBatchSteps = maxBatchSteps,
		reusableBuffers = buffers,
	}
end

return {
	DEFAULT_YP_UKKY_WEIGHT = DEFAULT_YP_UKKY_WEIGHT,
	createEngine = createEngine,
	benchmarkKernels = benchmarkKernels,
}
