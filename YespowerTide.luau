
-- === YespowerTide.luau PART 1/2 (Lines 1..1382 of 2764) ===
--!optimize 2
--!native
-- Module 1: YespowerTide.luau (N=2048, r=8, pers=NULL)
-- ARM64 (aarch64) + Delta Executor Optimized Kernel
-- Dual-entry:
--   1) Parallel Actor Worker when invoked via run_on_actor(actor, src, slotKey, sharedKey, runId, commId)
--   2) Engine API module when loaded via loadstring(src)()

local HAS_BYTESWAP = (type(bit32.byteswap) == "function")
local function bswap32(w: number): number
	if HAS_BYTESWAP then
		return bit32.byteswap(w)
	end
	return bit32.bor(
		bit32.bor(bit32.lshift(bit32.band(w, 0xFF), 24), bit32.lshift(bit32.band(w, 0xFF00), 8)),
		bit32.bor(bit32.band(bit32.rshift(w, 8), 0xFF00), bit32.rshift(w, 24))
	)
end

local INV_2E32 = 1.0 / 4294967296.0
local TWO_32 = 4294967296.0
local DEFAULT_YP_TIDE_WEIGHT = 2812.8
local WORK_UNIT_SCALE = 10000

local KAT_HEADER_HEX = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f"
local KAT_EXPECTED_HEX = "66cdd2fa32fd05c3c2bc8fc44744956c1ab17a929615a4062b7d4cbcf6afca6c"

local IV_SHA256: { number } = {
	0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
	0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
}

local K_SHA_BUF = buffer.create(256 + 64)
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
		buffer.writeu32(K_SHA_BUF, (i - 1) * 4, kInit[i])
	end
end

-- ============================================================================
-- Hot Compute Kernels (Placed First for Native CodeGen Priority & L1I Locality)
-- ============================================================================
local function sha256CompressWordsBuf(H: { number }, WBuf: buffer)
	local kb = K_SHA_BUF
	for bo = 64, 252, 4 do
		local w15 = buffer.readu32(WBuf, bo - 60)
		local w2 = buffer.readu32(WBuf, bo - 8)
		local s0 = bit32.bxor(bit32.rrotate(w15, 7), bit32.rrotate(w15, 18), bit32.rshift(w15, 3))
		local s1 = bit32.bxor(bit32.rrotate(w2, 17), bit32.rrotate(w2, 19), bit32.rshift(w2, 10))
		buffer.writeu32(WBuf, bo, buffer.readu32(WBuf, bo - 64) + s0 + buffer.readu32(WBuf, bo - 28) + s1)
	end

	local a, b, c, d = H[1], H[2], H[3], H[4]
	local e, f, g, h = H[5], H[6], H[7], H[8]
	for bo = 0, 252, 4 do
		local S1 = bit32.bxor(bit32.rrotate(e, 6), bit32.rrotate(e, 11), bit32.rrotate(e, 25))
		local ch = bit32.bxor(g, bit32.band(e, bit32.bxor(f, g)))
		local temp1 = h + S1 + ch + buffer.readu32(kb, bo) + buffer.readu32(WBuf, bo)
		local S0 = bit32.bxor(bit32.rrotate(a, 2), bit32.rrotate(a, 13), bit32.rrotate(a, 22))
		local maj = bit32.bor(bit32.band(a, b), bit32.band(c, bit32.bor(a, b)))
		local temp2 = S0 + maj
		h, g, f = g, f, e
		e = d + temp1
		d, c, b = c, b, a
		a = temp1 + temp2
	end

	H[1] = bit32.band(H[1] + a, 0xFFFFFFFF)
	H[2] = bit32.band(H[2] + b, 0xFFFFFFFF)
	H[3] = bit32.band(H[3] + c, 0xFFFFFFFF)
	H[4] = bit32.band(H[4] + d, 0xFFFFFFFF)
	H[5] = bit32.band(H[5] + e, 0xFFFFFFFF)
	H[6] = bit32.band(H[6] + f, 0xFFFFFFFF)
	H[7] = bit32.band(H[7] + g, 0xFFFFFFFF)
	H[8] = bit32.band(H[8] + h, 0xFFFFFFFF)
end

local function sha256CompressHdrFirst(H: { number }, hdrWords: { number }, WBuf: buffer)
	for i = 1, 16 do
		buffer.writeu32(WBuf, (i - 1) * 4, hdrWords[i])
	end
	sha256CompressWordsBuf(H, WBuf)
end

local function ypBlockmixPwxform10_r1(
	X: buffer, offB: number, S0: buffer, S1: buffer, S2: buffer, wByte: number
): (buffer, buffer, buffer, number)
	local lastOffB = offB + 64
	local p1 = buffer.readu32(X, lastOffB); local p2 = buffer.readu32(X, lastOffB + 4); local p3 = buffer.readu32(X, lastOffB + 8); local p4 = buffer.readu32(X, lastOffB + 12)
	local p5 = buffer.readu32(X, lastOffB + 16); local p6 = buffer.readu32(X, lastOffB + 20); local p7 = buffer.readu32(X, lastOffB + 24); local p8 = buffer.readu32(X, lastOffB + 28)
	local p9 = buffer.readu32(X, lastOffB + 32); local p10 = buffer.readu32(X, lastOffB + 36); local p11 = buffer.readu32(X, lastOffB + 40); local p12 = buffer.readu32(X, lastOffB + 44)
	local p13 = buffer.readu32(X, lastOffB + 48); local p14 = buffer.readu32(X, lastOffB + 52); local p15 = buffer.readu32(X, lastOffB + 56); local p16 = buffer.readu32(X, lastOffB + 60)
	for blk = 0, 1 do
		local bo = offB + blk * 64
		p1 = bit32.bxor(p1, buffer.readu32(X, bo)); p2 = bit32.bxor(p2, buffer.readu32(X, bo + 4))
		p3 = bit32.bxor(p3, buffer.readu32(X, bo + 8)); p4 = bit32.bxor(p4, buffer.readu32(X, bo + 12))
		p5 = bit32.bxor(p5, buffer.readu32(X, bo + 16)); p6 = bit32.bxor(p6, buffer.readu32(X, bo + 20))
		p7 = bit32.bxor(p7, buffer.readu32(X, bo + 24)); p8 = bit32.bxor(p8, buffer.readu32(X, bo + 28))
		p9 = bit32.bxor(p9, buffer.readu32(X, bo + 32)); p10 = bit32.bxor(p10, buffer.readu32(X, bo + 36))
		p11 = bit32.bxor(p11, buffer.readu32(X, bo + 40)); p12 = bit32.bxor(p12, buffer.readu32(X, bo + 44))
		p13 = bit32.bxor(p13, buffer.readu32(X, bo + 48)); p14 = bit32.bxor(p14, buffer.readu32(X, bo + 52))
		p15 = bit32.bxor(p15, buffer.readu32(X, bo + 56)); p16 = bit32.bxor(p16, buffer.readu32(X, bo + 60))
		local s0b, s1b, xh0, q0, q1s, mhi, t, ts, c
		s0b = bit32.band(p1, 0x7FF0); s1b = bit32.band(p2, 0x7FF0)
		xh0 = bit32.band(p2, 0xFFFF)
		q0 = p1 * xh0; q1s = (p1 * INV_2E32) * (p2 - xh0); mhi = math.floor(q1s)
		t = (q0 + buffer.readu32(S0, s0b)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = math.floor(ts)
		p1 = bit32.bxor((ts - c) * TWO_32, buffer.readu32(S1, s1b))
		p2 = bit32.bxor(mhi + c + buffer.readu32(S0, s0b + 4), buffer.readu32(S1, s1b + 4))
		xh0 = bit32.band(p4, 0xFFFF)
		q0 = p3 * xh0; q1s = (p3 * INV_2E32) * (p4 - xh0); mhi = math.floor(q1s)
		t = (q0 + buffer.readu32(S0, s0b + 8)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = math.floor(ts)
		p3 = bit32.bxor((ts - c) * TWO_32, buffer.readu32(S1, s1b + 8))
		p4 = bit32.bxor(mhi + c + buffer.readu32(S0, s0b + 12), buffer.readu32(S1, s1b + 12))
		buffer.writeu32(S0, wByte, p1); buffer.writeu32(S0, wByte + 4, p2); buffer.writeu32(S0, wByte + 8, p3); buffer.writeu32(S0, wByte + 12, p4)
		s0b = bit32.band(p5, 0x7FF0); s1b = bit32.band(p6, 0x7FF0)
		xh0 = bit32.band(p6, 0xFFFF)
		q0 = p5 * xh0; q1s = (p5 * INV_2E32) * (p6 - xh0); mhi = math.floor(q1s)
		t = (q0 + buffer.readu32(S0, s0b)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = math.floor(ts)
		p5 = bit32.bxor((ts - c) * TWO_32, buffer.readu32(S1, s1b))
		p6 = bit32.bxor(mhi + c + buffer.readu32(S0, s0b + 4), buffer.readu32(S1, s1b + 4))
		xh0 = bit32.band(p8, 0xFFFF)
		q0 = p7 * xh0; q1s = (p7 * INV_2E32) * (p8 - xh0); mhi = math.floor(q1s)
		t = (q0 + buffer.readu32(S0, s0b + 8)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = math.floor(ts)
		p7 = bit32.bxor((ts - c) * TWO_32, buffer.readu32(S1, s1b + 8))
		p8 = bit32.bxor(mhi + c + buffer.readu32(S0, s0b + 12), buffer.readu32(S1, s1b + 12))
		buffer.writeu32(S1, wByte, p5); buffer.writeu32(S1, wByte + 4, p6); buffer.writeu32(S1, wByte + 8, p7); buffer.writeu32(S1, wByte + 12, p8)
		s0b = bit32.band(p9, 0x7FF0); s1b = bit32.band(p10, 0x7FF0)
		xh0 = bit32.band(p10, 0xFFFF)
		q0 = p9 * xh0; q1s = (p9 * INV_2E32) * (p10 - xh0); mhi = math.floor(q1s)
		t = (q0 + buffer.readu32(S0, s0b)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = math.floor(ts)
		p9 = bit32.bxor((ts - c) * TWO_32, buffer.readu32(S1, s1b))
		p10 = bit32.bxor(mhi + c + buffer.readu32(S0, s0b + 4), buffer.readu32(S1, s1b + 4))
		xh0 = bit32.band(p12, 0xFFFF)
		q0 = p11 * xh0; q1s = (p11 * INV_2E32) * (p12 - xh0); mhi = math.floor(q1s)
		t = (q0 + buffer.readu32(S0, s0b + 8)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = math.floor(ts)
		p11 = bit32.bxor((ts - c) * TWO_32, buffer.readu32(S1, s1b + 8))
		p12 = bit32.bxor(mhi + c + buffer.readu32(S0, s0b + 12), buffer.readu32(S1, s1b + 12))
		buffer.writeu32(S0, wByte + 16, p9); buffer.writeu32(S0, wByte + 16 + 4, p10); buffer.writeu32(S0, wByte + 16 + 8, p11); buffer.writeu32(S0, wByte + 16 + 12, p12)
		s0b = bit32.band(p13, 0x7FF0); s1b = bit32.band(p14, 0x7FF0)
		xh0 = bit32.band(p14, 0xFFFF)
		q0 = p13 * xh0; q1s = (p13 * INV_2E32) * (p14 - xh0); mhi = math.floor(q1s)
		t = (q0 + buffer.readu32(S0, s0b)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = math.floor(ts)
		p13 = bit32.bxor((ts - c) * TWO_32, buffer.readu32(S1, s1b))
		p14 = bit32.bxor(mhi + c + buffer.readu32(S0, s0b + 4), buffer.readu32(S1, s1b + 4))
		xh0 = bit32.band(p16, 0xFFFF)
		q0 = p15 * xh0; q1s = (p15 * INV_2E32) * (p16 - xh0); mhi = math.floor(q1s)
		t = (q0 + buffer.readu32(S0, s0b + 8)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = math.floor(ts)
		p15 = bit32.bxor((ts - c) * TWO_32, buffer.readu32(S1, s1b + 8))
		p16 = bit32.bxor(mhi + c + buffer.readu32(S0, s0b + 12), buffer.readu32(S1, s1b + 12))
		buffer.writeu32(S1, wByte + 16, p13); buffer.writeu32(S1, wByte + 16 + 4, p14); buffer.writeu32(S1, wByte + 16 + 8, p15); buffer.writeu32(S1, wByte + 16 + 12, p16)
		local wR = wByte + 32
		for _ = 1, 2 do
			s0b = bit32.band(p1, 0x7FF0); s1b = bit32.band(p2, 0x7FF0)
			xh0 = bit32.band(p2, 0xFFFF)
			q0 = p1 * xh0; q1s = (p1 * INV_2E32) * (p2 - xh0); mhi = math.floor(q1s)
			t = (q0 + buffer.readu32(S0, s0b)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = math.floor(ts)
			p1 = bit32.bxor((ts - c) * TWO_32, buffer.readu32(S1, s1b))
			p2 = bit32.bxor(mhi + c + buffer.readu32(S0, s0b + 4), buffer.readu32(S1, s1b + 4))
			xh0 = bit32.band(p4, 0xFFFF)
			q0 = p3 * xh0; q1s = (p3 * INV_2E32) * (p4 - xh0); mhi = math.floor(q1s)
			t = (q0 + buffer.readu32(S0, s0b + 8)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = math.floor(ts)
			p3 = bit32.bxor((ts - c) * TWO_32, buffer.readu32(S1, s1b + 8))
			p4 = bit32.bxor(mhi + c + buffer.readu32(S0, s0b + 12), buffer.readu32(S1, s1b + 12))
			buffer.writeu32(S0, wR, p1); buffer.writeu32(S0, wR + 4, p2); buffer.writeu32(S0, wR + 8, p3); buffer.writeu32(S0, wR + 12, p4)
			s0b = bit32.band(p5, 0x7FF0); s1b = bit32.band(p6, 0x7FF0)
			xh0 = bit32.band(p6, 0xFFFF)
			q0 = p5 * xh0; q1s = (p5 * INV_2E32) * (p6 - xh0); mhi = math.floor(q1s)
			t = (q0 + buffer.readu32(S0, s0b)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = math.floor(ts)
			p5 = bit32.bxor((ts - c) * TWO_32, buffer.readu32(S1, s1b))
			p6 = bit32.bxor(mhi + c + buffer.readu32(S0, s0b + 4), buffer.readu32(S1, s1b + 4))
			xh0 = bit32.band(p8, 0xFFFF)
			q0 = p7 * xh0; q1s = (p7 * INV_2E32) * (p8 - xh0); mhi = math.floor(q1s)
			t = (q0 + buffer.readu32(S0, s0b + 8)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = math.floor(ts)
			p7 = bit32.bxor((ts - c) * TWO_32, buffer.readu32(S1, s1b + 8))
			p8 = bit32.bxor(mhi + c + buffer.readu32(S0, s0b + 12), buffer.readu32(S1, s1b + 12))
			buffer.writeu32(S1, wR, p5); buffer.writeu32(S1, wR + 4, p6); buffer.writeu32(S1, wR + 8, p7); buffer.writeu32(S1, wR + 12, p8)
			s0b = bit32.band(p9, 0x7FF0); s1b = bit32.band(p10, 0x7FF0)
			xh0 = bit32.band(p10, 0xFFFF)
			q0 = p9 * xh0; q1s = (p9 * INV_2E32) * (p10 - xh0); mhi = math.floor(q1s)
			t = (q0 + buffer.readu32(S0, s0b)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = math.floor(ts)
			p9 = bit32.bxor((ts - c) * TWO_32, buffer.readu32(S1, s1b))
			p10 = bit32.bxor(mhi + c + buffer.readu32(S0, s0b + 4), buffer.readu32(S1, s1b + 4))
			xh0 = bit32.band(p12, 0xFFFF)
			q0 = p11 * xh0; q1s = (p11 * INV_2E32) * (p12 - xh0); mhi = math.floor(q1s)
			t = (q0 + buffer.readu32(S0, s0b + 8)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = math.floor(ts)
			p11 = bit32.bxor((ts - c) * TWO_32, buffer.readu32(S1, s1b + 8))
			p12 = bit32.bxor(mhi + c + buffer.readu32(S0, s0b + 12), buffer.readu32(S1, s1b + 12))
			s0b = bit32.band(p13, 0x7FF0); s1b = bit32.band(p14, 0x7FF0)
			xh0 = bit32.band(p14, 0xFFFF)
			q0 = p13 * xh0; q1s = (p13 * INV_2E32) * (p14 - xh0); mhi = math.floor(q1s)
			t = (q0 + buffer.readu32(S0, s0b)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = math.floor(ts)
			p13 = bit32.bxor((ts - c) * TWO_32, buffer.readu32(S1, s1b))
			p14 = bit32.bxor(mhi + c + buffer.readu32(S0, s0b + 4), buffer.readu32(S1, s1b + 4))
			xh0 = bit32.band(p16, 0xFFFF)
			q0 = p15 * xh0; q1s = (p15 * INV_2E32) * (p16 - xh0); mhi = math.floor(q1s)
			t = (q0 + buffer.readu32(S0, s0b + 8)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = math.floor(ts)
			p15 = bit32.bxor((ts - c) * TWO_32, buffer.readu32(S1, s1b + 8))
			p16 = bit32.bxor(mhi + c + buffer.readu32(S0, s0b + 12), buffer.readu32(S1, s1b + 12))
			wR = wR + 16
		end
		S0, S1, S2 = S2, S0, S1
		wByte = bit32.band(wByte + 64, 32767)
		if blk == 0 then
			buffer.writeu32(X, bo, p1); buffer.writeu32(X, bo + 4, p2); buffer.writeu32(X, bo + 8, p3); buffer.writeu32(X, bo + 12, p4)
			buffer.writeu32(X, bo + 16, p5); buffer.writeu32(X, bo + 20, p6); buffer.writeu32(X, bo + 24, p7); buffer.writeu32(X, bo + 28, p8)
			buffer.writeu32(X, bo + 32, p9); buffer.writeu32(X, bo + 36, p10); buffer.writeu32(X, bo + 40, p11); buffer.writeu32(X, bo + 44, p12)
			buffer.writeu32(X, bo + 48, p13); buffer.writeu32(X, bo + 52, p14); buffer.writeu32(X, bo + 56, p15); buffer.writeu32(X, bo + 60, p16)
		end
	end
	local x0, x1, x2, x3   = p1,  p14, p11, p8
	local x4, x5, x6, x7   = p5,  p2,  p15, p12
	local x8, x9, x10, x11 = p9,  p6,  p3,  p16
	local x12, x13, x14, x15 = p13, p10,  p7,  p4
	x4  = bit32.bxor(x4,  bit32.rrotate(x0  + x12, 25)); x8  = bit32.bxor(x8,  bit32.rrotate(x4  + x0,  23))
	x12 = bit32.bxor(x12, bit32.rrotate(x8  + x4,  19)); x0  = bit32.bxor(x0,  bit32.rrotate(x12 + x8,  14))
	x9  = bit32.bxor(x9,  bit32.rrotate(x5  + x1,  25)); x13 = bit32.bxor(x13, bit32.rrotate(x9  + x5,  23))
	x1  = bit32.bxor(x1,  bit32.rrotate(x13 + x9,  19)); x5  = bit32.bxor(x5,  bit32.rrotate(x1  + x13, 14))
	x14 = bit32.bxor(x14, bit32.rrotate(x10 + x6,  25)); x2  = bit32.bxor(x2,  bit32.rrotate(x14 + x10, 23))
	x6  = bit32.bxor(x6,  bit32.rrotate(x2  + x14, 19)); x10 = bit32.bxor(x10, bit32.rrotate(x6  + x2,  14))
	x3  = bit32.bxor(x3,  bit32.rrotate(x15 + x11, 25)); x7  = bit32.bxor(x7,  bit32.rrotate(x3  + x15, 23))
	x11 = bit32.bxor(x11, bit32.rrotate(x7  + x3,  19)); x15 = bit32.bxor(x15, bit32.rrotate(x11 + x7,  14))
	x1  = bit32.bxor(x1,  bit32.rrotate(x0  + x3,  25)); x2  = bit32.bxor(x2,  bit32.rrotate(x1  + x0,  23))
	x3  = bit32.bxor(x3,  bit32.rrotate(x2  + x1,  19)); x0  = bit32.bxor(x0,  bit32.rrotate(x3  + x2,  14))
	x6  = bit32.bxor(x6,  bit32.rrotate(x5  + x4,  25)); x7  = bit32.bxor(x7,  bit32.rrotate(x6  + x5,  23))
	x4  = bit32.bxor(x4,  bit32.rrotate(x7  + x6,  19)); x5  = bit32.bxor(x5,  bit32.rrotate(x4  + x7,  14))
	x11 = bit32.bxor(x11, bit32.rrotate(x10 + x9,  25)); x8  = bit32.bxor(x8,  bit32.rrotate(x11 + x10, 23))
	x9  = bit32.bxor(x9,  bit32.rrotate(x8  + x11, 19)); x10 = bit32.bxor(x10, bit32.rrotate(x9  + x8,  14))
	x12 = bit32.bxor(x12, bit32.rrotate(x15 + x14, 25)); x13 = bit32.bxor(x13, bit32.rrotate(x12 + x15, 23))
	x14 = bit32.bxor(x14, bit32.rrotate(x13 + x12, 19)); x15 = bit32.bxor(x15, bit32.rrotate(x14 + x13, 14))
	p1 = bit32.band(p1 + x0, 0xFFFFFFFF); p2 = bit32.band(p2 + x5, 0xFFFFFFFF); p3 = bit32.band(p3 + x10, 0xFFFFFFFF); p4 = bit32.band(p4 + x15, 0xFFFFFFFF)
	p5 = bit32.band(p5 + x4, 0xFFFFFFFF); p6 = bit32.band(p6 + x9, 0xFFFFFFFF); p7 = bit32.band(p7 + x14, 0xFFFFFFFF); p8 = bit32.band(p8 + x3, 0xFFFFFFFF)
	p9 = bit32.band(p9 + x8, 0xFFFFFFFF); p10 = bit32.band(p10 + x13, 0xFFFFFFFF); p11 = bit32.band(p11 + x2, 0xFFFFFFFF); p12 = bit32.band(p12 + x7, 0xFFFFFFFF)
	p13 = bit32.band(p13 + x12, 0xFFFFFFFF); p14 = bit32.band(p14 + x1, 0xFFFFFFFF); p15 = bit32.band(p15 + x6, 0xFFFFFFFF); p16 = bit32.band(p16 + x11, 0xFFFFFFFF)
	buffer.writeu32(X, lastOffB, p1); buffer.writeu32(X, lastOffB + 4, p2); buffer.writeu32(X, lastOffB + 8, p3); buffer.writeu32(X, lastOffB + 12, p4)
	buffer.writeu32(X, lastOffB + 16, p5); buffer.writeu32(X, lastOffB + 20, p6); buffer.writeu32(X, lastOffB + 24, p7); buffer.writeu32(X, lastOffB + 28, p8)
	buffer.writeu32(X, lastOffB + 32, p9); buffer.writeu32(X, lastOffB + 36, p10); buffer.writeu32(X, lastOffB + 40, p11); buffer.writeu32(X, lastOffB + 44, p12)
	buffer.writeu32(X, lastOffB + 48, p13); buffer.writeu32(X, lastOffB + 52, p14); buffer.writeu32(X, lastOffB + 56, p15); buffer.writeu32(X, lastOffB + 60, p16)
	return S0, S1, S2, wByte
end

local function ypBlockmixPwxform10_r8_plain(
	V: buffer, inBase: number, outBase: number, S0: buffer, S1: buffer, S2: buffer, wByte: number
): (buffer, buffer, buffer, number)
	local p1 = buffer.readu32(V, inBase + 960); local p2 = buffer.readu32(V, inBase + 960 + 4); local p3 = buffer.readu32(V, inBase + 960 + 8); local p4 = buffer.readu32(V, inBase + 960 + 12)
	local p5 = buffer.readu32(V, inBase + 960 + 16); local p6 = buffer.readu32(V, inBase + 960 + 20); local p7 = buffer.readu32(V, inBase + 960 + 24); local p8 = buffer.readu32(V, inBase + 960 + 28)
	local p9 = buffer.readu32(V, inBase + 960 + 32); local p10 = buffer.readu32(V, inBase + 960 + 36); local p11 = buffer.readu32(V, inBase + 960 + 40); local p12 = buffer.readu32(V, inBase + 960 + 44)
	local p13 = buffer.readu32(V, inBase + 960 + 48); local p14 = buffer.readu32(V, inBase + 960 + 52); local p15 = buffer.readu32(V, inBase + 960 + 56); local p16 = buffer.readu32(V, inBase + 960 + 60)
	for blk = 0, 15 do
		local bo = blk * 64
		local io = inBase + bo
		local oo = outBase + bo
		p1 = bit32.bxor(p1, buffer.readu32(V, io)); p2 = bit32.bxor(p2, buffer.readu32(V, io + 4))
		p3 = bit32.bxor(p3, buffer.readu32(V, io + 8)); p4 = bit32.bxor(p4, buffer.readu32(V, io + 12))
		p5 = bit32.bxor(p5, buffer.readu32(V, io + 16)); p6 = bit32.bxor(p6, buffer.readu32(V, io + 20))
		p7 = bit32.bxor(p7, buffer.readu32(V, io + 24)); p8 = bit32.bxor(p8, buffer.readu32(V, io + 28))
		p9 = bit32.bxor(p9, buffer.readu32(V, io + 32)); p10 = bit32.bxor(p10, buffer.readu32(V, io + 36))
		p11 = bit32.bxor(p11, buffer.readu32(V, io + 40)); p12 = bit32.bxor(p12, buffer.readu32(V, io + 44))
		p13 = bit32.bxor(p13, buffer.readu32(V, io + 48)); p14 = bit32.bxor(p14, buffer.readu32(V, io + 52))
		p15 = bit32.bxor(p15, buffer.readu32(V, io + 56)); p16 = bit32.bxor(p16, buffer.readu32(V, io + 60))
		local s0b, s1b, xh0, q0, q1s, mhi, t, ts, c
		s0b = bit32.band(p1, 0x7FF0); s1b = bit32.band(p2, 0x7FF0)
		xh0 = bit32.band(p2, 0xFFFF)
		q0 = p1 * xh0; q1s = (p1 * INV_2E32) * (p2 - xh0); mhi = math.floor(q1s)
		t = (q0 + buffer.readu32(S0, s0b)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = math.floor(ts)
		p1 = bit32.bxor((ts - c) * TWO_32, buffer.readu32(S1, s1b))
		p2 = bit32.bxor(mhi + c + buffer.readu32(S0, s0b + 4), buffer.readu32(S1, s1b + 4))
		xh0 = bit32.band(p4, 0xFFFF)
		q0 = p3 * xh0; q1s = (p3 * INV_2E32) * (p4 - xh0); mhi = math.floor(q1s)
		t = (q0 + buffer.readu32(S0, s0b + 8)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = math.floor(ts)
		p3 = bit32.bxor((ts - c) * TWO_32, buffer.readu32(S1, s1b + 8))
		p4 = bit32.bxor(mhi + c + buffer.readu32(S0, s0b + 12), buffer.readu32(S1, s1b + 12))
		buffer.writeu32(S0, wByte, p1); buffer.writeu32(S0, wByte + 4, p2); buffer.writeu32(S0, wByte + 8, p3); buffer.writeu32(S0, wByte + 12, p4)
		s0b = bit32.band(p5, 0x7FF0); s1b = bit32.band(p6, 0x7FF0)
		xh0 = bit32.band(p6, 0xFFFF)
		q0 = p5 * xh0; q1s = (p5 * INV_2E32) * (p6 - xh0); mhi = math.floor(q1s)
		t = (q0 + buffer.readu32(S0, s0b)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = math.floor(ts)
		p5 = bit32.bxor((ts - c) * TWO_32, buffer.readu32(S1, s1b))
		p6 = bit32.bxor(mhi + c + buffer.readu32(S0, s0b + 4), buffer.readu32(S1, s1b + 4))
		xh0 = bit32.band(p8, 0xFFFF)
		q0 = p7 * xh0; q1s = (p7 * INV_2E32) * (p8 - xh0); mhi = math.floor(q1s)
		t = (q0 + buffer.readu32(S0, s0b + 8)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = math.floor(ts)
		p7 = bit32.bxor((ts - c) * TWO_32, buffer.readu32(S1, s1b + 8))
		p8 = bit32.bxor(mhi + c + buffer.readu32(S0, s0b + 12), buffer.readu32(S1, s1b + 12))
		buffer.writeu32(S1, wByte, p5); buffer.writeu32(S1, wByte + 4, p6); buffer.writeu32(S1, wByte + 8, p7); buffer.writeu32(S1, wByte + 12, p8)
		s0b = bit32.band(p9, 0x7FF0); s1b = bit32.band(p10, 0x7FF0)
		xh0 = bit32.band(p10, 0xFFFF)
		q0 = p9 * xh0; q1s = (p9 * INV_2E32) * (p10 - xh0); mhi = math.floor(q1s)
		t = (q0 + buffer.readu32(S0, s0b)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = math.floor(ts)
		p9 = bit32.bxor((ts - c) * TWO_32, buffer.readu32(S1, s1b))
		p10 = bit32.bxor(mhi + c + buffer.readu32(S0, s0b + 4), buffer.readu32(S1, s1b + 4))
		xh0 = bit32.band(p12, 0xFFFF)
		q0 = p11 * xh0; q1s = (p11 * INV_2E32) * (p12 - xh0); mhi = math.floor(q1s)
		t = (q0 + buffer.readu32(S0, s0b + 8)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = math.floor(ts)
		p11 = bit32.bxor((ts - c) * TWO_32, buffer.readu32(S1, s1b + 8))
		p12 = bit32.bxor(mhi + c + buffer.readu32(S0, s0b + 12), buffer.readu32(S1, s1b + 12))
		buffer.writeu32(S0, wByte + 16, p9); buffer.writeu32(S0, wByte + 16 + 4, p10); buffer.writeu32(S0, wByte + 16 + 8, p11); buffer.writeu32(S0, wByte + 16 + 12, p12)
		s0b = bit32.band(p13, 0x7FF0); s1b = bit32.band(p14, 0x7FF0)
		xh0 = bit32.band(p14, 0xFFFF)
		q0 = p13 * xh0; q1s = (p13 * INV_2E32) * (p14 - xh0); mhi = math.floor(q1s)
		t = (q0 + buffer.readu32(S0, s0b)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = math.floor(ts)
		p13 = bit32.bxor((ts - c) * TWO_32, buffer.readu32(S1, s1b))
		p14 = bit32.bxor(mhi + c + buffer.readu32(S0, s0b + 4), buffer.readu32(S1, s1b + 4))
		xh0 = bit32.band(p16, 0xFFFF)
		q0 = p15 * xh0; q1s = (p15 * INV_2E32) * (p16 - xh0); mhi = math.floor(q1s)
		t = (q0 + buffer.readu32(S0, s0b + 8)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = math.floor(ts)
		p15 = bit32.bxor((ts - c) * TWO_32, buffer.readu32(S1, s1b + 8))
		p16 = bit32.bxor(mhi + c + buffer.readu32(S0, s0b + 12), buffer.readu32(S1, s1b + 12))
		buffer.writeu32(S1, wByte + 16, p13); buffer.writeu32(S1, wByte + 16 + 4, p14); buffer.writeu32(S1, wByte + 16 + 8, p15); buffer.writeu32(S1, wByte + 16 + 12, p16)
		local wR = wByte + 32
		for _ = 1, 2 do
			s0b = bit32.band(p1, 0x7FF0); s1b = bit32.band(p2, 0x7FF0)
			xh0 = bit32.band(p2, 0xFFFF)
			q0 = p1 * xh0; q1s = (p1 * INV_2E32) * (p2 - xh0); mhi = math.floor(q1s)
			t = (q0 + buffer.readu32(S0, s0b)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = math.floor(ts)
			p1 = bit32.bxor((ts - c) * TWO_32, buffer.readu32(S1, s1b))
			p2 = bit32.bxor(mhi + c + buffer.readu32(S0, s0b + 4), buffer.readu32(S1, s1b + 4))
			xh0 = bit32.band(p4, 0xFFFF)
			q0 = p3 * xh0; q1s = (p3 * INV_2E32) * (p4 - xh0); mhi = math.floor(q1s)
			t = (q0 + buffer.readu32(S0, s0b + 8)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = math.floor(ts)
			p3 = bit32.bxor((ts - c) * TWO_32, buffer.readu32(S1, s1b + 8))
			p4 = bit32.bxor(mhi + c + buffer.readu32(S0, s0b + 12), buffer.readu32(S1, s1b + 12))
			buffer.writeu32(S0, wR, p1); buffer.writeu32(S0, wR + 4, p2); buffer.writeu32(S0, wR + 8, p3); buffer.writeu32(S0, wR + 12, p4)
			s0b = bit32.band(p5, 0x7FF0); s1b = bit32.band(p6, 0x7FF0)
			xh0 = bit32.band(p6, 0xFFFF)
			q0 = p5 * xh0; q1s = (p5 * INV_2E32) * (p6 - xh0); mhi = math.floor(q1s)
			t = (q0 + buffer.readu32(S0, s0b)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = math.floor(ts)
			p5 = bit32.bxor((ts - c) * TWO_32, buffer.readu32(S1, s1b))
			p6 = bit32.bxor(mhi + c + buffer.readu32(S0, s0b + 4), buffer.readu32(S1, s1b + 4))
			xh0 = bit32.band(p8, 0xFFFF)
			q0 = p7 * xh0; q1s = (p7 * INV_2E32) * (p8 - xh0); mhi = math.floor(q1s)
			t = (q0 + buffer.readu32(S0, s0b + 8)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = math.floor(ts)
			p7 = bit32.bxor((ts - c) * TWO_32, buffer.readu32(S1, s1b + 8))
			p8 = bit32.bxor(mhi + c + buffer.readu32(S0, s0b + 12), buffer.readu32(S1, s1b + 12))
			buffer.writeu32(S1, wR, p5); buffer.writeu32(S1, wR + 4, p6); buffer.writeu32(S1, wR + 8, p7); buffer.writeu32(S1, wR + 12, p8)
			s0b = bit32.band(p9, 0x7FF0); s1b = bit32.band(p10, 0x7FF0)
			xh0 = bit32.band(p10, 0xFFFF)
			q0 = p9 * xh0; q1s = (p9 * INV_2E32) * (p10 - xh0); mhi = math.floor(q1s)
			t = (q0 + buffer.readu32(S0, s0b)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = math.floor(ts)
			p9 = bit32.bxor((ts - c) * TWO_32, buffer.readu32(S1, s1b))
			p10 = bit32.bxor(mhi + c + buffer.readu32(S0, s0b + 4), buffer.readu32(S1, s1b + 4))
			xh0 = bit32.band(p12, 0xFFFF)
			q0 = p11 * xh0; q1s = (p11 * INV_2E32) * (p12 - xh0); mhi = math.floor(q1s)
			t = (q0 + buffer.readu32(S0, s0b + 8)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = math.floor(ts)
			p11 = bit32.bxor((ts - c) * TWO_32, buffer.readu32(S1, s1b + 8))
			p12 = bit32.bxor(mhi + c + buffer.readu32(S0, s0b + 12), buffer.readu32(S1, s1b + 12))
			s0b = bit32.band(p13, 0x7FF0); s1b = bit32.band(p14, 0x7FF0)
			xh0 = bit32.band(p14, 0xFFFF)
			q0 = p13 * xh0; q1s = (p13 * INV_2E32) * (p14 - xh0); mhi = math.floor(q1s)
			t = (q0 + buffer.readu32(S0, s0b)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = math.floor(ts)
			p13 = bit32.bxor((ts - c) * TWO_32, buffer.readu32(S1, s1b))
			p14 = bit32.bxor(mhi + c + buffer.readu32(S0, s0b + 4), buffer.readu32(S1, s1b + 4))
			xh0 = bit32.band(p16, 0xFFFF)
			q0 = p15 * xh0; q1s = (p15 * INV_2E32) * (p16 - xh0); mhi = math.floor(q1s)
			t = (q0 + buffer.readu32(S0, s0b + 8)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = math.floor(ts)
			p15 = bit32.bxor((ts - c) * TWO_32, buffer.readu32(S1, s1b + 8))
			p16 = bit32.bxor(mhi + c + buffer.readu32(S0, s0b + 12), buffer.readu32(S1, s1b + 12))
			wR = wR + 16
		end
		S0, S1, S2 = S2, S0, S1
		wByte = bit32.band(wByte + 64, 32767)
		if blk < 15 then
			buffer.writeu32(V, oo, p1); buffer.writeu32(V, oo + 4, p2); buffer.writeu32(V, oo + 8, p3); buffer.writeu32(V, oo + 12, p4)
			buffer.writeu32(V, oo + 16, p5); buffer.writeu32(V, oo + 20, p6); buffer.writeu32(V, oo + 24, p7); buffer.writeu32(V, oo + 28, p8)
			buffer.writeu32(V, oo + 32, p9); buffer.writeu32(V, oo + 36, p10); buffer.writeu32(V, oo + 40, p11); buffer.writeu32(V, oo + 44, p12)
			buffer.writeu32(V, oo + 48, p13); buffer.writeu32(V, oo + 52, p14); buffer.writeu32(V, oo + 56, p15); buffer.writeu32(V, oo + 60, p16)
		end
	end
	local x0, x1, x2, x3   = p1,  p14, p11, p8
	local x4, x5, x6, x7   = p5,  p2,  p15, p12
	local x8, x9, x10, x11 = p9,  p6,  p3,  p16
	local x12, x13, x14, x15 = p13, p10,  p7,  p4
	x4  = bit32.bxor(x4,  bit32.rrotate(x0  + x12, 25)); x8  = bit32.bxor(x8,  bit32.rrotate(x4  + x0,  23))
	x12 = bit32.bxor(x12, bit32.rrotate(x8  + x4,  19)); x0  = bit32.bxor(x0,  bit32.rrotate(x12 + x8,  14))
	x9  = bit32.bxor(x9,  bit32.rrotate(x5  + x1,  25)); x13 = bit32.bxor(x13, bit32.rrotate(x9  + x5,  23))
	x1  = bit32.bxor(x1,  bit32.rrotate(x13 + x9,  19)); x5  = bit32.bxor(x5,  bit32.rrotate(x1  + x13, 14))
	x14 = bit32.bxor(x14, bit32.rrotate(x10 + x6,  25)); x2  = bit32.bxor(x2,  bit32.rrotate(x14 + x10, 23))
	x6  = bit32.bxor(x6,  bit32.rrotate(x2  + x14, 19)); x10 = bit32.bxor(x10, bit32.rrotate(x6  + x2,  14))
	x3  = bit32.bxor(x3,  bit32.rrotate(x15 + x11, 25)); x7  = bit32.bxor(x7,  bit32.rrotate(x3  + x15, 23))
	x11 = bit32.bxor(x11, bit32.rrotate(x7  + x3,  19)); x15 = bit32.bxor(x15, bit32.rrotate(x11 + x7,  14))
	x1  = bit32.bxor(x1,  bit32.rrotate(x0  + x3,  25)); x2  = bit32.bxor(x2,  bit32.rrotate(x1  + x0,  23))
	x3  = bit32.bxor(x3,  bit32.rrotate(x2  + x1,  19)); x0  = bit32.bxor(x0,  bit32.rrotate(x3  + x2,  14))
	x6  = bit32.bxor(x6,  bit32.rrotate(x5  + x4,  25)); x7  = bit32.bxor(x7,  bit32.rrotate(x6  + x5,  23))
	x4  = bit32.bxor(x4,  bit32.rrotate(x7  + x6,  19)); x5  = bit32.bxor(x5,  bit32.rrotate(x4  + x7,  14))
	x11 = bit32.bxor(x11, bit32.rrotate(x10 + x9,  25)); x8  = bit32.bxor(x8,  bit32.rrotate(x11 + x10, 23))
	x9  = bit32.bxor(x9,  bit32.rrotate(x8  + x11, 19)); x10 = bit32.bxor(x10, bit32.rrotate(x9  + x8,  14))
	x12 = bit32.bxor(x12, bit32.rrotate(x15 + x14, 25)); x13 = bit32.bxor(x13, bit32.rrotate(x12 + x15, 23))
	x14 = bit32.bxor(x14, bit32.rrotate(x13 + x12, 19)); x15 = bit32.bxor(x15, bit32.rrotate(x14 + x13, 14))
	p1 = bit32.band(p1 + x0, 0xFFFFFFFF); p2 = bit32.band(p2 + x5, 0xFFFFFFFF); p3 = bit32.band(p3 + x10, 0xFFFFFFFF); p4 = bit32.band(p4 + x15, 0xFFFFFFFF)
	p5 = bit32.band(p5 + x4, 0xFFFFFFFF); p6 = bit32.band(p6 + x9, 0xFFFFFFFF); p7 = bit32.band(p7 + x14, 0xFFFFFFFF); p8 = bit32.band(p8 + x3, 0xFFFFFFFF)
	p9 = bit32.band(p9 + x8, 0xFFFFFFFF); p10 = bit32.band(p10 + x13, 0xFFFFFFFF); p11 = bit32.band(p11 + x2, 0xFFFFFFFF); p12 = bit32.band(p12 + x7, 0xFFFFFFFF)
	p13 = bit32.band(p13 + x12, 0xFFFFFFFF); p14 = bit32.band(p14 + x1, 0xFFFFFFFF); p15 = bit32.band(p15 + x6, 0xFFFFFFFF); p16 = bit32.band(p16 + x11, 0xFFFFFFFF)
	buffer.writeu32(V, outBase + 960, p1); buffer.writeu32(V, outBase + 960 + 4, p2); buffer.writeu32(V, outBase + 960 + 8, p3); buffer.writeu32(V, outBase + 960 + 12, p4)
	buffer.writeu32(V, outBase + 960 + 16, p5); buffer.writeu32(V, outBase + 960 + 20, p6); buffer.writeu32(V, outBase + 960 + 24, p7); buffer.writeu32(V, outBase + 960 + 28, p8)
	buffer.writeu32(V, outBase + 960 + 32, p9); buffer.writeu32(V, outBase + 960 + 36, p10); buffer.writeu32(V, outBase + 960 + 40, p11); buffer.writeu32(V, outBase + 960 + 44, p12)
	buffer.writeu32(V, outBase + 960 + 48, p13); buffer.writeu32(V, outBase + 960 + 52, p14); buffer.writeu32(V, outBase + 960 + 56, p15); buffer.writeu32(V, outBase + 960 + 60, p16)
	return S0, S1, S2, wByte
end

local function runPhase2Slice(
	S0: buffer, S1: buffer, S2: buffer, X1: buffer,
	ypStep: number, stepEnd: number, pow2: number, mask: number
): (number, number)
	local curStep = ypStep
	local t1 = buffer.readu32(X1, 64); local t2 = buffer.readu32(X1, 64 + 4); local t3 = buffer.readu32(X1, 64 + 8); local t4 = buffer.readu32(X1, 64 + 12)
	local t5 = buffer.readu32(X1, 64 + 16); local t6 = buffer.readu32(X1, 64 + 20); local t7 = buffer.readu32(X1, 64 + 24); local t8 = buffer.readu32(X1, 64 + 28)
	local t9 = buffer.readu32(X1, 64 + 32); local t10 = buffer.readu32(X1, 64 + 36); local t11 = buffer.readu32(X1, 64 + 40); local t12 = buffer.readu32(X1, 64 + 44)
	local t13 = buffer.readu32(X1, 64 + 48); local t14 = buffer.readu32(X1, 64 + 52); local t15 = buffer.readu32(X1, 64 + 56); local t16 = buffer.readu32(X1, 64 + 60)
	while curStep <= stepEnd do
		while (pow2 * 2) <= curStep do
			pow2 = pow2 * 2
			mask = pow2 - 1
		end
		local segEnd = (curStep < 2) and curStep or math.min(stepEnd, pow2 * 2 - 1)
		local dstS = (curStep < 256) and S0 or ((curStep < 512) and S1 or S2)
		for step = curStep, segEnd do
			buffer.copy(dstS, bit32.band(step, 255) * 128, X1, 0, 128)
			if step > 1 then
				local j = bit32.band(t1, mask) + (step - pow2)
				local srcS = (j < 256) and S0 or ((j < 512) and S1 or S2)
				local jb = bit32.band(j, 255) * 128
				t1 = bit32.bxor(t1, buffer.readu32(srcS, jb + 64)); t2 = bit32.bxor(t2, buffer.readu32(srcS, jb + 64 + 4))
				t3 = bit32.bxor(t3, buffer.readu32(srcS, jb + 64 + 8)); t4 = bit32.bxor(t4, buffer.readu32(srcS, jb + 64 + 12))
				t5 = bit32.bxor(t5, buffer.readu32(srcS, jb + 64 + 16)); t6 = bit32.bxor(t6, buffer.readu32(srcS, jb + 64 + 20))
				t7 = bit32.bxor(t7, buffer.readu32(srcS, jb + 64 + 24)); t8 = bit32.bxor(t8, buffer.readu32(srcS, jb + 64 + 28))
				t9 = bit32.bxor(t9, buffer.readu32(srcS, jb + 64 + 32)); t10 = bit32.bxor(t10, buffer.readu32(srcS, jb + 64 + 36))
				t11 = bit32.bxor(t11, buffer.readu32(srcS, jb + 64 + 40)); t12 = bit32.bxor(t12, buffer.readu32(srcS, jb + 64 + 44))
				t13 = bit32.bxor(t13, buffer.readu32(srcS, jb + 64 + 48)); t14 = bit32.bxor(t14, buffer.readu32(srcS, jb + 64 + 52))
				t15 = bit32.bxor(t15, buffer.readu32(srcS, jb + 64 + 56)); t16 = bit32.bxor(t16, buffer.readu32(srcS, jb + 64 + 60))
				t1 = bit32.bxor(t1, buffer.readu32(X1, 0), buffer.readu32(srcS, jb))
				t2 = bit32.bxor(t2, buffer.readu32(X1, 0 + 4), buffer.readu32(srcS, jb + 4))
				t3 = bit32.bxor(t3, buffer.readu32(X1, 0 + 8), buffer.readu32(srcS, jb + 8))
				t4 = bit32.bxor(t4, buffer.readu32(X1, 0 + 12), buffer.readu32(srcS, jb + 12))
				t5 = bit32.bxor(t5, buffer.readu32(X1, 0 + 16), buffer.readu32(srcS, jb + 16))
				t6 = bit32.bxor(t6, buffer.readu32(X1, 0 + 20), buffer.readu32(srcS, jb + 20))
				t7 = bit32.bxor(t7, buffer.readu32(X1, 0 + 24), buffer.readu32(srcS, jb + 24))
				t8 = bit32.bxor(t8, buffer.readu32(X1, 0 + 28), buffer.readu32(srcS, jb + 28))
				t9 = bit32.bxor(t9, buffer.readu32(X1, 0 + 32), buffer.readu32(srcS, jb + 32))
				t10 = bit32.bxor(t10, buffer.readu32(X1, 0 + 36), buffer.readu32(srcS, jb + 36))
				t11 = bit32.bxor(t11, buffer.readu32(X1, 0 + 40), buffer.readu32(srcS, jb + 40))
				t12 = bit32.bxor(t12, buffer.readu32(X1, 0 + 44), buffer.readu32(srcS, jb + 44))
				t13 = bit32.bxor(t13, buffer.readu32(X1, 0 + 48), buffer.readu32(srcS, jb + 48))
				t14 = bit32.bxor(t14, buffer.readu32(X1, 0 + 52), buffer.readu32(srcS, jb + 52))
				t15 = bit32.bxor(t15, buffer.readu32(X1, 0 + 56), buffer.readu32(srcS, jb + 56))
				t16 = bit32.bxor(t16, buffer.readu32(X1, 0 + 60), buffer.readu32(srcS, jb + 60))
				local x0, x1, x2, x3   = t1,  t14, t11, t8
				local x4, x5, x6, x7   = t5,  t2,  t15, t12
				local x8, x9, x10, x11 = t9,  t6,  t3,  t16
				local x12, x13, x14, x15 = t13, t10,  t7,  t4
				x4  = bit32.bxor(x4,  bit32.rrotate(x0  + x12, 25)); x8  = bit32.bxor(x8,  bit32.rrotate(x4  + x0,  23))
				x12 = bit32.bxor(x12, bit32.rrotate(x8  + x4,  19)); x0  = bit32.bxor(x0,  bit32.rrotate(x12 + x8,  14))
				x9  = bit32.bxor(x9,  bit32.rrotate(x5  + x1,  25)); x13 = bit32.bxor(x13, bit32.rrotate(x9  + x5,  23))
				x1  = bit32.bxor(x1,  bit32.rrotate(x13 + x9,  19)); x5  = bit32.bxor(x5,  bit32.rrotate(x1  + x13, 14))
				x14 = bit32.bxor(x14, bit32.rrotate(x10 + x6,  25)); x2  = bit32.bxor(x2,  bit32.rrotate(x14 + x10, 23))
				x6  = bit32.bxor(x6,  bit32.rrotate(x2  + x14, 19)); x10 = bit32.bxor(x10, bit32.rrotate(x6  + x2,  14))
				x3  = bit32.bxor(x3,  bit32.rrotate(x15 + x11, 25)); x7  = bit32.bxor(x7,  bit32.rrotate(x3  + x15, 23))
				x11 = bit32.bxor(x11, bit32.rrotate(x7  + x3,  19)); x15 = bit32.bxor(x15, bit32.rrotate(x11 + x7,  14))
				x1  = bit32.bxor(x1,  bit32.rrotate(x0  + x3,  25)); x2  = bit32.bxor(x2,  bit32.rrotate(x1  + x0,  23))
				x3  = bit32.bxor(x3,  bit32.rrotate(x2  + x1,  19)); x0  = bit32.bxor(x0,  bit32.rrotate(x3  + x2,  14))
				x6  = bit32.bxor(x6,  bit32.rrotate(x5  + x4,  25)); x7  = bit32.bxor(x7,  bit32.rrotate(x6  + x5,  23))
				x4  = bit32.bxor(x4,  bit32.rrotate(x7  + x6,  19)); x5  = bit32.bxor(x5,  bit32.rrotate(x4  + x7,  14))
				x11 = bit32.bxor(x11, bit32.rrotate(x10 + x9,  25)); x8  = bit32.bxor(x8,  bit32.rrotate(x11 + x10, 23))
				x9  = bit32.bxor(x9,  bit32.rrotate(x8  + x11, 19)); x10 = bit32.bxor(x10, bit32.rrotate(x9  + x8,  14))
				x12 = bit32.bxor(x12, bit32.rrotate(x15 + x14, 25)); x13 = bit32.bxor(x13, bit32.rrotate(x12 + x15, 23))
				x14 = bit32.bxor(x14, bit32.rrotate(x13 + x12, 19)); x15 = bit32.bxor(x15, bit32.rrotate(x14 + x13, 14))
				t1 = bit32.band(t1 + x0, 0xFFFFFFFF); t2 = bit32.band(t2 + x5, 0xFFFFFFFF); t3 = bit32.band(t3 + x10, 0xFFFFFFFF); t4 = bit32.band(t4 + x15, 0xFFFFFFFF)
				t5 = bit32.band(t5 + x4, 0xFFFFFFFF); t6 = bit32.band(t6 + x9, 0xFFFFFFFF); t7 = bit32.band(t7 + x14, 0xFFFFFFFF); t8 = bit32.band(t8 + x3, 0xFFFFFFFF)
				t9 = bit32.band(t9 + x8, 0xFFFFFFFF); t10 = bit32.band(t10 + x13, 0xFFFFFFFF); t11 = bit32.band(t11 + x2, 0xFFFFFFFF); t12 = bit32.band(t12 + x7, 0xFFFFFFFF)
				t13 = bit32.band(t13 + x12, 0xFFFFFFFF); t14 = bit32.band(t14 + x1, 0xFFFFFFFF); t15 = bit32.band(t15 + x6, 0xFFFFFFFF); t16 = bit32.band(t16 + x11, 0xFFFFFFFF)
				buffer.writeu32(X1, 0, t1); buffer.writeu32(X1, 0 + 4, t2); buffer.writeu32(X1, 0 + 8, t3); buffer.writeu32(X1, 0 + 12, t4)
				buffer.writeu32(X1, 0 + 16, t5); buffer.writeu32(X1, 0 + 20, t6); buffer.writeu32(X1, 0 + 24, t7); buffer.writeu32(X1, 0 + 28, t8)
				buffer.writeu32(X1, 0 + 32, t9); buffer.writeu32(X1, 0 + 36, t10); buffer.writeu32(X1, 0 + 40, t11); buffer.writeu32(X1, 0 + 44, t12)
				buffer.writeu32(X1, 0 + 48, t13); buffer.writeu32(X1, 0 + 52, t14); buffer.writeu32(X1, 0 + 56, t15); buffer.writeu32(X1, 0 + 60, t16)
				t1 = bit32.bxor(t1, buffer.readu32(X1, 64), buffer.readu32(srcS, jb + 64))
				t2 = bit32.bxor(t2, buffer.readu32(X1, 64 + 4), buffer.readu32(srcS, jb + 64 + 4))
				t3 = bit32.bxor(t3, buffer.readu32(X1, 64 + 8), buffer.readu32(srcS, jb + 64 + 8))
				t4 = bit32.bxor(t4, buffer.readu32(X1, 64 + 12), buffer.readu32(srcS, jb + 64 + 12))
				t5 = bit32.bxor(t5, buffer.readu32(X1, 64 + 16), buffer.readu32(srcS, jb + 64 + 16))
				t6 = bit32.bxor(t6, buffer.readu32(X1, 64 + 20), buffer.readu32(srcS, jb + 64 + 20))
				t7 = bit32.bxor(t7, buffer.readu32(X1, 64 + 24), buffer.readu32(srcS, jb + 64 + 24))
				t8 = bit32.bxor(t8, buffer.readu32(X1, 64 + 28), buffer.readu32(srcS, jb + 64 + 28))
				t9 = bit32.bxor(t9, buffer.readu32(X1, 64 + 32), buffer.readu32(srcS, jb + 64 + 32))
				t10 = bit32.bxor(t10, buffer.readu32(X1, 64 + 36), buffer.readu32(srcS, jb + 64 + 36))
				t11 = bit32.bxor(t11, buffer.readu32(X1, 64 + 40), buffer.readu32(srcS, jb + 64 + 40))
				t12 = bit32.bxor(t12, buffer.readu32(X1, 64 + 44), buffer.readu32(srcS, jb + 64 + 44))
				t13 = bit32.bxor(t13, buffer.readu32(X1, 64 + 48), buffer.readu32(srcS, jb + 64 + 48))
				t14 = bit32.bxor(t14, buffer.readu32(X1, 64 + 52), buffer.readu32(srcS, jb + 64 + 52))
				t15 = bit32.bxor(t15, buffer.readu32(X1, 64 + 56), buffer.readu32(srcS, jb + 64 + 56))
				t16 = bit32.bxor(t16, buffer.readu32(X1, 64 + 60), buffer.readu32(srcS, jb + 64 + 60))
				local x0, x1, x2, x3   = t1,  t14, t11, t8
				local x4, x5, x6, x7   = t5,  t2,  t15, t12
				local x8, x9, x10, x11 = t9,  t6,  t3,  t16
				local x12, x13, x14, x15 = t13, t10,  t7,  t4
				x4  = bit32.bxor(x4,  bit32.rrotate(x0  + x12, 25)); x8  = bit32.bxor(x8,  bit32.rrotate(x4  + x0,  23))
				x12 = bit32.bxor(x12, bit32.rrotate(x8  + x4,  19)); x0  = bit32.bxor(x0,  bit32.rrotate(x12 + x8,  14))
				x9  = bit32.bxor(x9,  bit32.rrotate(x5  + x1,  25)); x13 = bit32.bxor(x13, bit32.rrotate(x9  + x5,  23))
				x1  = bit32.bxor(x1,  bit32.rrotate(x13 + x9,  19)); x5  = bit32.bxor(x5,  bit32.rrotate(x1  + x13, 14))
				x14 = bit32.bxor(x14, bit32.rrotate(x10 + x6,  25)); x2  = bit32.bxor(x2,  bit32.rrotate(x14 + x10, 23))
				x6  = bit32.bxor(x6,  bit32.rrotate(x2  + x14, 19)); x10 = bit32.bxor(x10, bit32.rrotate(x6  + x2,  14))
				x3  = bit32.bxor(x3,  bit32.rrotate(x15 + x11, 25)); x7  = bit32.bxor(x7,  bit32.rrotate(x3  + x15, 23))
				x11 = bit32.bxor(x11, bit32.rrotate(x7  + x3,  19)); x15 = bit32.bxor(x15, bit32.rrotate(x11 + x7,  14))
				x1  = bit32.bxor(x1,  bit32.rrotate(x0  + x3,  25)); x2  = bit32.bxor(x2,  bit32.rrotate(x1  + x0,  23))
				x3  = bit32.bxor(x3,  bit32.rrotate(x2  + x1,  19)); x0  = bit32.bxor(x0,  bit32.rrotate(x3  + x2,  14))
				x6  = bit32.bxor(x6,  bit32.rrotate(x5  + x4,  25)); x7  = bit32.bxor(x7,  bit32.rrotate(x6  + x5,  23))
				x4  = bit32.bxor(x4,  bit32.rrotate(x7  + x6,  19)); x5  = bit32.bxor(x5,  bit32.rrotate(x4  + x7,  14))
				x11 = bit32.bxor(x11, bit32.rrotate(x10 + x9,  25)); x8  = bit32.bxor(x8,  bit32.rrotate(x11 + x10, 23))
				x9  = bit32.bxor(x9,  bit32.rrotate(x8  + x11, 19)); x10 = bit32.bxor(x10, bit32.rrotate(x9  + x8,  14))
				x12 = bit32.bxor(x12, bit32.rrotate(x15 + x14, 25)); x13 = bit32.bxor(x13, bit32.rrotate(x12 + x15, 23))
				x14 = bit32.bxor(x14, bit32.rrotate(x13 + x12, 19)); x15 = bit32.bxor(x15, bit32.rrotate(x14 + x13, 14))
				t1 = bit32.band(t1 + x0, 0xFFFFFFFF); t2 = bit32.band(t2 + x5, 0xFFFFFFFF); t3 = bit32.band(t3 + x10, 0xFFFFFFFF); t4 = bit32.band(t4 + x15, 0xFFFFFFFF)
				t5 = bit32.band(t5 + x4, 0xFFFFFFFF); t6 = bit32.band(t6 + x9, 0xFFFFFFFF); t7 = bit32.band(t7 + x14, 0xFFFFFFFF); t8 = bit32.band(t8 + x3, 0xFFFFFFFF)
				t9 = bit32.band(t9 + x8, 0xFFFFFFFF); t10 = bit32.band(t10 + x13, 0xFFFFFFFF); t11 = bit32.band(t11 + x2, 0xFFFFFFFF); t12 = bit32.band(t12 + x7, 0xFFFFFFFF)
				t13 = bit32.band(t13 + x12, 0xFFFFFFFF); t14 = bit32.band(t14 + x1, 0xFFFFFFFF); t15 = bit32.band(t15 + x6, 0xFFFFFFFF); t16 = bit32.band(t16 + x11, 0xFFFFFFFF)
				buffer.writeu32(X1, 64, t1); buffer.writeu32(X1, 64 + 4, t2); buffer.writeu32(X1, 64 + 8, t3); buffer.writeu32(X1, 64 + 12, t4)
				buffer.writeu32(X1, 64 + 16, t5); buffer.writeu32(X1, 64 + 20, t6); buffer.writeu32(X1, 64 + 24, t7); buffer.writeu32(X1, 64 + 28, t8)
				buffer.writeu32(X1, 64 + 32, t9); buffer.writeu32(X1, 64 + 36, t10); buffer.writeu32(X1, 64 + 40, t11); buffer.writeu32(X1, 64 + 44, t12)
				buffer.writeu32(X1, 64 + 48, t13); buffer.writeu32(X1, 64 + 52, t14); buffer.writeu32(X1, 64 + 56, t15); buffer.writeu32(X1, 64 + 60, t16)
			else
				t1 = bit32.bxor(t1, buffer.readu32(X1, 0)); t2 = bit32.bxor(t2, buffer.readu32(X1, 0 + 4))
				t3 = bit32.bxor(t3, buffer.readu32(X1, 0 + 8)); t4 = bit32.bxor(t4, buffer.readu32(X1, 0 + 12))
				t5 = bit32.bxor(t5, buffer.readu32(X1, 0 + 16)); t6 = bit32.bxor(t6, buffer.readu32(X1, 0 + 20))
				t7 = bit32.bxor(t7, buffer.readu32(X1, 0 + 24)); t8 = bit32.bxor(t8, buffer.readu32(X1, 0 + 28))
				t9 = bit32.bxor(t9, buffer.readu32(X1, 0 + 32)); t10 = bit32.bxor(t10, buffer.readu32(X1, 0 + 36))
				t11 = bit32.bxor(t11, buffer.readu32(X1, 0 + 40)); t12 = bit32.bxor(t12, buffer.readu32(X1, 0 + 44))
				t13 = bit32.bxor(t13, buffer.readu32(X1, 0 + 48)); t14 = bit32.bxor(t14, buffer.readu32(X1, 0 + 52))
				t15 = bit32.bxor(t15, buffer.readu32(X1, 0 + 56)); t16 = bit32.bxor(t16, buffer.readu32(X1, 0 + 60))
				local x0, x1, x2, x3   = t1,  t14, t11, t8
				local x4, x5, x6, x7   = t5,  t2,  t15, t12
				local x8, x9, x10, x11 = t9,  t6,  t3,  t16
				local x12, x13, x14, x15 = t13, t10,  t7,  t4
				x4  = bit32.bxor(x4,  bit32.rrotate(x0  + x12, 25)); x8  = bit32.bxor(x8,  bit32.rrotate(x4  + x0,  23))
				x12 = bit32.bxor(x12, bit32.rrotate(x8  + x4,  19)); x0  = bit32.bxor(x0,  bit32.rrotate(x12 + x8,  14))
				x9  = bit32.bxor(x9,  bit32.rrotate(x5  + x1,  25)); x13 = bit32.bxor(x13, bit32.rrotate(x9  + x5,  23))
				x1  = bit32.bxor(x1,  bit32.rrotate(x13 + x9,  19)); x5  = bit32.bxor(x5,  bit32.rrotate(x1  + x13, 14))
				x14 = bit32.bxor(x14, bit32.rrotate(x10 + x6,  25)); x2  = bit32.bxor(x2,  bit32.rrotate(x14 + x10, 23))
				x6  = bit32.bxor(x6,  bit32.rrotate(x2  + x14, 19)); x10 = bit32.bxor(x10, bit32.rrotate(x6  + x2,  14))
				x3  = bit32.bxor(x3,  bit32.rrotate(x15 + x11, 25)); x7  = bit32.bxor(x7,  bit32.rrotate(x3  + x15, 23))
				x11 = bit32.bxor(x11, bit32.rrotate(x7  + x3,  19)); x15 = bit32.bxor(x15, bit32.rrotate(x11 + x7,  14))
				x1  = bit32.bxor(x1,  bit32.rrotate(x0  + x3,  25)); x2  = bit32.bxor(x2,  bit32.rrotate(x1  + x0,  23))
				x3  = bit32.bxor(x3,  bit32.rrotate(x2  + x1,  19)); x0  = bit32.bxor(x0,  bit32.rrotate(x3  + x2,  14))
				x6  = bit32.bxor(x6,  bit32.rrotate(x5  + x4,  25)); x7  = bit32.bxor(x7,  bit32.rrotate(x6  + x5,  23))
				x4  = bit32.bxor(x4,  bit32.rrotate(x7  + x6,  19)); x5  = bit32.bxor(x5,  bit32.rrotate(x4  + x7,  14))
				x11 = bit32.bxor(x11, bit32.rrotate(x10 + x9,  25)); x8  = bit32.bxor(x8,  bit32.rrotate(x11 + x10, 23))
				x9  = bit32.bxor(x9,  bit32.rrotate(x8  + x11, 19)); x10 = bit32.bxor(x10, bit32.rrotate(x9  + x8,  14))
				x12 = bit32.bxor(x12, bit32.rrotate(x15 + x14, 25)); x13 = bit32.bxor(x13, bit32.rrotate(x12 + x15, 23))
				x14 = bit32.bxor(x14, bit32.rrotate(x13 + x12, 19)); x15 = bit32.bxor(x15, bit32.rrotate(x14 + x13, 14))
				t1 = bit32.band(t1 + x0, 0xFFFFFFFF); t2 = bit32.band(t2 + x5, 0xFFFFFFFF); t3 = bit32.band(t3 + x10, 0xFFFFFFFF); t4 = bit32.band(t4 + x15, 0xFFFFFFFF)
				t5 = bit32.band(t5 + x4, 0xFFFFFFFF); t6 = bit32.band(t6 + x9, 0xFFFFFFFF); t7 = bit32.band(t7 + x14, 0xFFFFFFFF); t8 = bit32.band(t8 + x3, 0xFFFFFFFF)
				t9 = bit32.band(t9 + x8, 0xFFFFFFFF); t10 = bit32.band(t10 + x13, 0xFFFFFFFF); t11 = bit32.band(t11 + x2, 0xFFFFFFFF); t12 = bit32.band(t12 + x7, 0xFFFFFFFF)
				t13 = bit32.band(t13 + x12, 0xFFFFFFFF); t14 = bit32.band(t14 + x1, 0xFFFFFFFF); t15 = bit32.band(t15 + x6, 0xFFFFFFFF); t16 = bit32.band(t16 + x11, 0xFFFFFFFF)
				buffer.writeu32(X1, 0, t1); buffer.writeu32(X1, 0 + 4, t2); buffer.writeu32(X1, 0 + 8, t3); buffer.writeu32(X1, 0 + 12, t4)
				buffer.writeu32(X1, 0 + 16, t5); buffer.writeu32(X1, 0 + 20, t6); buffer.writeu32(X1, 0 + 24, t7); buffer.writeu32(X1, 0 + 28, t8)
				buffer.writeu32(X1, 0 + 32, t9); buffer.writeu32(X1, 0 + 36, t10); buffer.writeu32(X1, 0 + 40, t11); buffer.writeu32(X1, 0 + 44, t12)
				buffer.writeu32(X1, 0 + 48, t13); buffer.writeu32(X1, 0 + 52, t14); buffer.writeu32(X1, 0 + 56, t15); buffer.writeu32(X1, 0 + 60, t16)
				t1 = bit32.bxor(t1, buffer.readu32(X1, 64)); t2 = bit32.bxor(t2, buffer.readu32(X1, 64 + 4))
				t3 = bit32.bxor(t3, buffer.readu32(X1, 64 + 8)); t4 = bit32.bxor(t4, buffer.readu32(X1, 64 + 12))
				t5 = bit32.bxor(t5, buffer.readu32(X1, 64 + 16)); t6 = bit32.bxor(t6, buffer.readu32(X1, 64 + 20))
				t7 = bit32.bxor(t7, buffer.readu32(X1, 64 + 24)); t8 = bit32.bxor(t8, buffer.readu32(X1, 64 + 28))
				t9 = bit32.bxor(t9, buffer.readu32(X1, 64 + 32)); t10 = bit32.bxor(t10, buffer.readu32(X1, 64 + 36))
				t11 = bit32.bxor(t11, buffer.readu32(X1, 64 + 40)); t12 = bit32.bxor(t12, buffer.readu32(X1, 64 + 44))
				t13 = bit32.bxor(t13, buffer.readu32(X1, 64 + 48)); t14 = bit32.bxor(t14, buffer.readu32(X1, 64 + 52))
				t15 = bit32.bxor(t15, buffer.readu32(X1, 64 + 56)); t16 = bit32.bxor(t16, buffer.readu32(X1, 64 + 60))
				local x0, x1, x2, x3   = t1,  t14, t11, t8
				local x4, x5, x6, x7   = t5,  t2,  t15, t12
				local x8, x9, x10, x11 = t9,  t6,  t3,  t16
				local x12, x13, x14, x15 = t13, t10,  t7,  t4
				x4  = bit32.bxor(x4,  bit32.rrotate(x0  + x12, 25)); x8  = bit32.bxor(x8,  bit32.rrotate(x4  + x0,  23))
				x12 = bit32.bxor(x12, bit32.rrotate(x8  + x4,  19)); x0  = bit32.bxor(x0,  bit32.rrotate(x12 + x8,  14))
				x9  = bit32.bxor(x9,  bit32.rrotate(x5  + x1,  25)); x13 = bit32.bxor(x13, bit32.rrotate(x9  + x5,  23))
				x1  = bit32.bxor(x1,  bit32.rrotate(x13 + x9,  19)); x5  = bit32.bxor(x5,  bit32.rrotate(x1  + x13, 14))
				x14 = bit32.bxor(x14, bit32.rrotate(x10 + x6,  25)); x2  = bit32.bxor(x2,  bit32.rrotate(x14 + x10, 23))
				x6  = bit32.bxor(x6,  bit32.rrotate(x2  + x14, 19)); x10 = bit32.bxor(x10, bit32.rrotate(x6  + x2,  14))
				x3  = bit32.bxor(x3,  bit32.rrotate(x15 + x11, 25)); x7  = bit32.bxor(x7,  bit32.rrotate(x3  + x15, 23))
				x11 = bit32.bxor(x11, bit32.rrotate(x7  + x3,  19)); x15 = bit32.bxor(x15, bit32.rrotate(x11 + x7,  14))
				x1  = bit32.bxor(x1,  bit32.rrotate(x0  + x3,  25)); x2  = bit32.bxor(x2,  bit32.rrotate(x1  + x0,  23))
				x3  = bit32.bxor(x3,  bit32.rrotate(x2  + x1,  19)); x0  = bit32.bxor(x0,  bit32.rrotate(x3  + x2,  14))
				x6  = bit32.bxor(x6,  bit32.rrotate(x5  + x4,  25)); x7  = bit32.bxor(x7,  bit32.rrotate(x6  + x5,  23))
				x4  = bit32.bxor(x4,  bit32.rrotate(x7  + x6,  19)); x5  = bit32.bxor(x5,  bit32.rrotate(x4  + x7,  14))
				x11 = bit32.bxor(x11, bit32.rrotate(x10 + x9,  25)); x8  = bit32.bxor(x8,  bit32.rrotate(x11 + x10, 23))
				x9  = bit32.bxor(x9,  bit32.rrotate(x8  + x11, 19)); x10 = bit32.bxor(x10, bit32.rrotate(x9  + x8,  14))
				x12 = bit32.bxor(x12, bit32.rrotate(x15 + x14, 25)); x13 = bit32.bxor(x13, bit32.rrotate(x12 + x15, 23))
				x14 = bit32.bxor(x14, bit32.rrotate(x13 + x12, 19)); x15 = bit32.bxor(x15, bit32.rrotate(x14 + x13, 14))
				t1 = bit32.band(t1 + x0, 0xFFFFFFFF); t2 = bit32.band(t2 + x5, 0xFFFFFFFF); t3 = bit32.band(t3 + x10, 0xFFFFFFFF); t4 = bit32.band(t4 + x15, 0xFFFFFFFF)
				t5 = bit32.band(t5 + x4, 0xFFFFFFFF); t6 = bit32.band(t6 + x9, 0xFFFFFFFF); t7 = bit32.band(t7 + x14, 0xFFFFFFFF); t8 = bit32.band(t8 + x3, 0xFFFFFFFF)
				t9 = bit32.band(t9 + x8, 0xFFFFFFFF); t10 = bit32.band(t10 + x13, 0xFFFFFFFF); t11 = bit32.band(t11 + x2, 0xFFFFFFFF); t12 = bit32.band(t12 + x7, 0xFFFFFFFF)
				t13 = bit32.band(t13 + x12, 0xFFFFFFFF); t14 = bit32.band(t14 + x1, 0xFFFFFFFF); t15 = bit32.band(t15 + x6, 0xFFFFFFFF); t16 = bit32.band(t16 + x11, 0xFFFFFFFF)
				buffer.writeu32(X1, 64, t1); buffer.writeu32(X1, 64 + 4, t2); buffer.writeu32(X1, 64 + 8, t3); buffer.writeu32(X1, 64 + 12, t4)
				buffer.writeu32(X1, 64 + 16, t5); buffer.writeu32(X1, 64 + 20, t6); buffer.writeu32(X1, 64 + 24, t7); buffer.writeu32(X1, 64 + 28, t8)
				buffer.writeu32(X1, 64 + 32, t9); buffer.writeu32(X1, 64 + 36, t10); buffer.writeu32(X1, 64 + 40, t11); buffer.writeu32(X1, 64 + 44, t12)
				buffer.writeu32(X1, 64 + 48, t13); buffer.writeu32(X1, 64 + 52, t14); buffer.writeu32(X1, 64 + 56, t15); buffer.writeu32(X1, 64 + 60, t16)
			end
		end
		curStep = segEnd + 1
	end
	return pow2, mask
end

local function runPhase3SliceLoop(
	V: buffer, S0: buffer, S1: buffer, S2: buffer,
	ypStep: number, stepEnd: number, pow2: number, mask: number, wByte: number
): (number, number, buffer, buffer, buffer, number)
	local curStep = ypStep
	while curStep <= stepEnd and curStep < 2 do
		S0, S1, S2, wByte = ypBlockmixPwxform10_r8_plain(V, curStep * 1024, (curStep + 1) * 1024, S0, S1, S2, wByte)
		curStep = curStep + 1
	end
	if curStep > stepEnd then
		return pow2, mask, S0, S1, S2, wByte
	end

	local p1 = buffer.readu32(V, curStep * 1024 + 960); local p2 = buffer.readu32(V, curStep * 1024 + 960 + 4); local p3 = buffer.readu32(V, curStep * 1024 + 960 + 8); local p4 = buffer.readu32(V, curStep * 1024 + 960 + 12)
	local p5 = buffer.readu32(V, curStep * 1024 + 960 + 16); local p6 = buffer.readu32(V, curStep * 1024 + 960 + 20); local p7 = buffer.readu32(V, curStep * 1024 + 960 + 24); local p8 = buffer.readu32(V, curStep * 1024 + 960 + 28)
	local p9 = buffer.readu32(V, curStep * 1024 + 960 + 32); local p10 = buffer.readu32(V, curStep * 1024 + 960 + 36); local p11 = buffer.readu32(V, curStep * 1024 + 960 + 40); local p12 = buffer.readu32(V, curStep * 1024 + 960 + 44)
	local p13 = buffer.readu32(V, curStep * 1024 + 960 + 48); local p14 = buffer.readu32(V, curStep * 1024 + 960 + 52); local p15 = buffer.readu32(V, curStep * 1024 + 960 + 56); local p16 = buffer.readu32(V, curStep * 1024 + 960 + 60)

	while curStep <= stepEnd do
		while (pow2 * 2) <= curStep do
			pow2 = pow2 * 2
			mask = pow2 - 1
		end
		local segEnd = math.min(stepEnd, pow2 * 2 - 1)
		for step = curStep, segEnd do
			local inBase = step * 1024
			local outBase = inBase + 1024
			local jbase = (bit32.band(p1, mask) + (step - pow2)) * 1024
			p1 = bit32.bxor(p1, buffer.readu32(V, jbase + 960)); p2 = bit32.bxor(p2, buffer.readu32(V, jbase + 960 + 4))
			p3 = bit32.bxor(p3, buffer.readu32(V, jbase + 960 + 8)); p4 = bit32.bxor(p4, buffer.readu32(V, jbase + 960 + 12))
			p5 = bit32.bxor(p5, buffer.readu32(V, jbase + 960 + 16)); p6 = bit32.bxor(p6, buffer.readu32(V, jbase + 960 + 20))
			p7 = bit32.bxor(p7, buffer.readu32(V, jbase + 960 + 24)); p8 = bit32.bxor(p8, buffer.readu32(V, jbase + 960 + 28))
			p9 = bit32.bxor(p9, buffer.readu32(V, jbase + 960 + 32)); p10 = bit32.bxor(p10, buffer.readu32(V, jbase + 960 + 36))
			p11 = bit32.bxor(p11, buffer.readu32(V, jbase + 960 + 40)); p12 = bit32.bxor(p12, buffer.readu32(V, jbase + 960 + 44))
			p13 = bit32.bxor(p13, buffer.readu32(V, jbase + 960 + 48)); p14 = bit32.bxor(p14, buffer.readu32(V, jbase + 960 + 52))
			p15 = bit32.bxor(p15, buffer.readu32(V, jbase + 960 + 56)); p16 = bit32.bxor(p16, buffer.readu32(V, jbase + 960 + 60))

			for blk = 0, 15 do
				local bo = blk * 64
				local io = inBase + bo
				local vo = jbase + bo
				local oo = outBase + bo
				p1 = bit32.bxor(p1, buffer.readu32(V, io), buffer.readu32(V, vo))
				p2 = bit32.bxor(p2, buffer.readu32(V, io + 4), buffer.readu32(V, vo + 4))
				p3 = bit32.bxor(p3, buffer.readu32(V, io + 8), buffer.readu32(V, vo + 8))
				p4 = bit32.bxor(p4, buffer.readu32(V, io + 12), buffer.readu32(V, vo + 12))
				p5 = bit32.bxor(p5, buffer.readu32(V, io + 16), buffer.readu32(V, vo + 16))
				p6 = bit32.bxor(p6, buffer.readu32(V, io + 20), buffer.readu32(V, vo + 20))
				p7 = bit32.bxor(p7, buffer.readu32(V, io + 24), buffer.readu32(V, vo + 24))
				p8 = bit32.bxor(p8, buffer.readu32(V, io + 28), buffer.readu32(V, vo + 28))
				p9 = bit32.bxor(p9, buffer.readu32(V, io + 32), buffer.readu32(V, vo + 32))
				p10 = bit32.bxor(p10, buffer.readu32(V, io + 36), buffer.readu32(V, vo + 36))
				p11 = bit32.bxor(p11, buffer.readu32(V, io + 40), buffer.readu32(V, vo + 40))
				p12 = bit32.bxor(p12, buffer.readu32(V, io + 44), buffer.readu32(V, vo + 44))
				p13 = bit32.bxor(p13, buffer.readu32(V, io + 48), buffer.readu32(V, vo + 48))
				p14 = bit32.bxor(p14, buffer.readu32(V, io + 52), buffer.readu32(V, vo + 52))
				p15 = bit32.bxor(p15, buffer.readu32(V, io + 56), buffer.readu32(V, vo + 56))
				p16 = bit32.bxor(p16, buffer.readu32(V, io + 60), buffer.readu32(V, vo + 60))

				local s0b, s1b, xh0, q0, q1s, mhi, t, ts, c
				-- Round 0
				s0b = bit32.band(p1, 0x7FF0); s1b = bit32.band(p2, 0x7FF0)
				xh0 = bit32.band(p2, 0xFFFF)
				q0 = p1 * xh0; q1s = (p1 * INV_2E32) * (p2 - xh0); mhi = math.floor(q1s)
				t = (q0 + buffer.readu32(S0, s0b)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = math.floor(ts)
				p1 = bit32.bxor((ts - c) * TWO_32, buffer.readu32(S1, s1b))
				p2 = bit32.bxor(mhi + c + buffer.readu32(S0, s0b + 4), buffer.readu32(S1, s1b + 4))
				xh0 = bit32.band(p4, 0xFFFF)
				q0 = p3 * xh0; q1s = (p3 * INV_2E32) * (p4 - xh0); mhi = math.floor(q1s)
				t = (q0 + buffer.readu32(S0, s0b + 8)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = math.floor(ts)
				p3 = bit32.bxor((ts - c) * TWO_32, buffer.readu32(S1, s1b + 8))
				p4 = bit32.bxor(mhi + c + buffer.readu32(S0, s0b + 12), buffer.readu32(S1, s1b + 12))
				buffer.writeu32(S0, wByte, p1); buffer.writeu32(S0, wByte + 4, p2); buffer.writeu32(S0, wByte + 8, p3); buffer.writeu32(S0, wByte + 12, p4)
				s0b = bit32.band(p5, 0x7FF0); s1b = bit32.band(p6, 0x7FF0)
				xh0 = bit32.band(p6, 0xFFFF)
				q0 = p5 * xh0; q1s = (p5 * INV_2E32) * (p6 - xh0); mhi = math.floor(q1s)
				t = (q0 + buffer.readu32(S0, s0b)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = math.floor(ts)
				p5 = bit32.bxor((ts - c) * TWO_32, buffer.readu32(S1, s1b))
				p6 = bit32.bxor(mhi + c + buffer.readu32(S0, s0b + 4), buffer.readu32(S1, s1b + 4))
				xh0 = bit32.band(p8, 0xFFFF)
				q0 = p7 * xh0; q1s = (p7 * INV_2E32) * (p8 - xh0); mhi = math.floor(q1s)
				t = (q0 + buffer.readu32(S0, s0b + 8)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = math.floor(ts)
				p7 = bit32.bxor((ts - c) * TWO_32, buffer.readu32(S1, s1b + 8))
				p8 = bit32.bxor(mhi + c + buffer.readu32(S0, s0b + 12), buffer.readu32(S1, s1b + 12))
				buffer.writeu32(S1, wByte, p5); buffer.writeu32(S1, wByte + 4, p6); buffer.writeu32(S1, wByte + 8, p7); buffer.writeu32(S1, wByte + 12, p8)
				s0b = bit32.band(p9, 0x7FF0); s1b = bit32.band(p10, 0x7FF0)
				xh0 = bit32.band(p10, 0xFFFF)
				q0 = p9 * xh0; q1s = (p9 * INV_2E32) * (p10 - xh0); mhi = math.floor(q1s)
				t = (q0 + buffer.readu32(S0, s0b)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = math.floor(ts)
				p9 = bit32.bxor((ts - c) * TWO_32, buffer.readu32(S1, s1b))
				p10 = bit32.bxor(mhi + c + buffer.readu32(S0, s0b + 4), buffer.readu32(S1, s1b + 4))
				xh0 = bit32.band(p12, 0xFFFF)
				q0 = p11 * xh0; q1s = (p11 * INV_2E32) * (p12 - xh0); mhi = math.floor(q1s)
				t = (q0 + buffer.readu32(S0, s0b + 8)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = math.floor(ts)
				p11 = bit32.bxor((ts - c) * TWO_32, buffer.readu32(S1, s1b + 8))
				p12 = bit32.bxor(mhi + c + buffer.readu32(S0, s0b + 12), buffer.readu32(S1, s1b + 12))
				buffer.writeu32(S0, wByte + 16, p9); buffer.writeu32(S0, wByte + 16 + 4, p10); buffer.writeu32(S0, wByte + 16 + 8, p11); buffer.writeu32(S0, wByte + 16 + 12, p12)
				s0b = bit32.band(p13, 0x7FF0); s1b = bit32.band(p14, 0x7FF0)
				xh0 = bit32.band(p14, 0xFFFF)
				q0 = p13 * xh0; q1s = (p13 * INV_2E32) * (p14 - xh0); mhi = math.floor(q1s)
				t = (q0 + buffer.readu32(S0, s0b)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = math.floor(ts)
				p13 = bit32.bxor((ts - c) * TWO_32, buffer.readu32(S1, s1b))
				p14 = bit32.bxor(mhi + c + buffer.readu32(S0, s0b + 4), buffer.readu32(S1, s1b + 4))
				xh0 = bit32.band(p16, 0xFFFF)
				q0 = p15 * xh0; q1s = (p15 * INV_2E32) * (p16 - xh0); mhi = math.floor(q1s)
				t = (q0 + buffer.readu32(S0, s0b + 8)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = math.floor(ts)
				p15 = bit32.bxor((ts - c) * TWO_32, buffer.readu32(S1, s1b + 8))
				p16 = bit32.bxor(mhi + c + buffer.readu32(S0, s0b + 12), buffer.readu32(S1, s1b + 12))
				buffer.writeu32(S1, wByte + 16, p13); buffer.writeu32(S1, wByte + 16 + 4, p14); buffer.writeu32(S1, wByte + 16 + 8, p15); buffer.writeu32(S1, wByte + 16 + 12, p16)
				local wR = wByte + 32
				for _ = 1, 2 do
					s0b = bit32.band(p1, 0x7FF0); s1b = bit32.band(p2, 0x7FF0)
					xh0 = bit32.band(p2, 0xFFFF)
					q0 = p1 * xh0; q1s = (p1 * INV_2E32) * (p2 - xh0); mhi = math.floor(q1s)
					t = (q0 + buffer.readu32(S0, s0b)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = math.floor(ts)
					p1 = bit32.bxor((ts - c) * TWO_32, buffer.readu32(S1, s1b))
					p2 = bit32.bxor(mhi + c + buffer.readu32(S0, s0b + 4), buffer.readu32(S1, s1b + 4))
					xh0 = bit32.band(p4, 0xFFFF)
					q0 = p3 * xh0; q1s = (p3 * INV_2E32) * (p4 - xh0); mhi = math.floor(q1s)
					t = (q0 + buffer.readu32(S0, s0b + 8)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = math.floor(ts)
					p3 = bit32.bxor((ts - c) * TWO_32, buffer.readu32(S1, s1b + 8))
					p4 = bit32.bxor(mhi + c + buffer.readu32(S0, s0b + 12), buffer.readu32(S1, s1b + 12))
					buffer.writeu32(S0, wR, p1); buffer.writeu32(S0, wR + 4, p2); buffer.writeu32(S0, wR + 8, p3); buffer.writeu32(S0, wR + 12, p4)
					s0b = bit32.band(p5, 0x7FF0); s1b = bit32.band(p6, 0x7FF0)
					xh0 = bit32.band(p6, 0xFFFF)
					q0 = p5 * xh0; q1s = (p5 * INV_2E32) * (p6 - xh0); mhi = math.floor(q1s)
					t = (q0 + buffer.readu32(S0, s0b)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = math.floor(ts)
					p5 = bit32.bxor((ts - c) * TWO_32, buffer.readu32(S1, s1b))
					p6 = bit32.bxor(mhi + c + buffer.readu32(S0, s0b + 4), buffer.readu32(S1, s1b + 4))
					xh0 = bit32.band(p8, 0xFFFF)
					q0 = p7 * xh0; q1s = (p7 * INV_2E32) * (p8 - xh0); mhi = math.floor(q1s)
					t = (q0 + buffer.readu32(S0, s0b + 8)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = math.floor(ts)
					p7 = bit32.bxor((ts - c) * TWO_32, buffer.readu32(S1, s1b + 8))
					p8 = bit32.bxor(mhi + c + buffer.readu32(S0, s0b + 12), buffer.readu32(S1, s1b + 12))
					buffer.writeu32(S1, wR, p5); buffer.writeu32(S1, wR + 4, p6); buffer.writeu32(S1, wR + 8, p7); buffer.writeu32(S1, wR + 12, p8)
					s0b = bit32.band(p9, 0x7FF0); s1b = bit32.band(p10, 0x7FF0)
					xh0 = bit32.band(p10, 0xFFFF)
					q0 = p9 * xh0; q1s = (p9 * INV_2E32) * (p10 - xh0); mhi = math.floor(q1s)
					t = (q0 + buffer.readu32(S0, s0b)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = math.floor(ts)
					p9 = bit32.bxor((ts - c) * TWO_32, buffer.readu32(S1, s1b))
					p10 = bit32.bxor(mhi + c + buffer.readu32(S0, s0b + 4), buffer.readu32(S1, s1b + 4))
					xh0 = bit32.band(p12, 0xFFFF)
					q0 = p11 * xh0; q1s = (p11 * INV_2E32) * (p12 - xh0); mhi = math.floor(q1s)
					t = (q0 + buffer.readu32(S0, s0b + 8)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = math.floor(ts)
					p11 = bit32.bxor((ts - c) * TWO_32, buffer.readu32(S1, s1b + 8))
					p12 = bit32.bxor(mhi + c + buffer.readu32(S0, s0b + 12), buffer.readu32(S1, s1b + 12))
					s0b = bit32.band(p13, 0x7FF0); s1b = bit32.band(p14, 0x7FF0)
					xh0 = bit32.band(p14, 0xFFFF)
					q0 = p13 * xh0; q1s = (p13 * INV_2E32) * (p14 - xh0); mhi = math.floor(q1s)
					t = (q0 + buffer.readu32(S0, s0b)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = math.floor(ts)
					p13 = bit32.bxor((ts - c) * TWO_32, buffer.readu32(S1, s1b))
					p14 = bit32.bxor(mhi + c + buffer.readu32(S0, s0b + 4), buffer.readu32(S1, s1b + 4))
					xh0 = bit32.band(p16, 0xFFFF)
					q0 = p15 * xh0; q1s = (p15 * INV_2E32) * (p16 - xh0); mhi = math.floor(q1s)
					t = (q0 + buffer.readu32(S0, s0b + 8)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = math.floor(ts)
					p15 = bit32.bxor((ts - c) * TWO_32, buffer.readu32(S1, s1b + 8))
					p16 = bit32.bxor(mhi + c + buffer.readu32(S0, s0b + 12), buffer.readu32(S1, s1b + 12))
					wR = wR + 16
				end
				S0, S1, S2 = S2, S0, S1
				wByte = bit32.band(wByte + 64, 32767)
				if blk < 15 then
					buffer.writeu32(V, oo, p1); buffer.writeu32(V, oo + 4, p2); buffer.writeu32(V, oo + 8, p3); buffer.writeu32(V, oo + 12, p4)
					buffer.writeu32(V, oo + 16, p5); buffer.writeu32(V, oo + 20, p6); buffer.writeu32(V, oo + 24, p7); buffer.writeu32(V, oo + 28, p8)
					buffer.writeu32(V, oo + 32, p9); buffer.writeu32(V, oo + 36, p10); buffer.writeu32(V, oo + 40, p11); buffer.writeu32(V, oo + 44, p12)
					buffer.writeu32(V, oo + 48, p13); buffer.writeu32(V, oo + 52, p14); buffer.writeu32(V, oo + 56, p15); buffer.writeu32(V, oo + 60, p16)
				end
			end

			local x0, x1, x2, x3   = p1,  p14, p11, p8
			local x4, x5, x6, x7   = p5,  p2,  p15, p12
			local x8, x9, x10, x11 = p9,  p6,  p3,  p16
			local x12, x13, x14, x15 = p13, p10,  p7,  p4
			x4  = bit32.bxor(x4,  bit32.rrotate(x0  + x12, 25)); x8  = bit32.bxor(x8,  bit32.rrotate(x4  + x0,  23))
			x12 = bit32.bxor(x12, bit32.rrotate(x8  + x4,  19)); x0  = bit32.bxor(x0,  bit32.rrotate(x12 + x8,  14))
			x9  = bit32.bxor(x9,  bit32.rrotate(x5  + x1,  25)); x13 = bit32.bxor(x13, bit32.rrotate(x9  + x5,  23))
			x1  = bit32.bxor(x1,  bit32.rrotate(x13 + x9,  19)); x5  = bit32.bxor(x5,  bit32.rrotate(x1  + x13, 14))
			x14 = bit32.bxor(x14, bit32.rrotate(x10 + x6,  25)); x2  = bit32.bxor(x2,  bit32.rrotate(x14 + x10, 23))
			x6  = bit32.bxor(x6,  bit32.rrotate(x2  + x14, 19)); x10 = bit32.bxor(x10, bit32.rrotate(x6  + x2,  14))
			x3  = bit32.bxor(x3,  bit32.rrotate(x15 + x11, 25)); x7  = bit32.bxor(x7,  bit32.rrotate(x3  + x15, 23))
			x11 = bit32.bxor(x11, bit32.rrotate(x7  + x3,  19)); x15 = bit32.bxor(x15, bit32.rrotate(x11 + x7,  14))
			x1  = bit32.bxor(x1,  bit32.rrotate(x0  + x3,  25)); x2  = bit32.bxor(x2,  bit32.rrotate(x1  + x0,  23))
			x3  = bit32.bxor(x3,  bit32.rrotate(x2  + x1,  19)); x0  = bit32.bxor(x0,  bit32.rrotate(x3  + x2,  14))
			x6  = bit32.bxor(x6,  bit32.rrotate(x5  + x4,  25)); x7  = bit32.bxor(x7,  bit32.rrotate(x6  + x5,  23))
			x4  = bit32.bxor(x4,  bit32.rrotate(x7  + x6,  19)); x5  = bit32.bxor(x5,  bit32.rrotate(x4  + x7,  14))
			x11 = bit32.bxor(x11, bit32.rrotate(x10 + x9,  25)); x8  = bit32.bxor(x8,  bit32.rrotate(x11 + x10, 23))
			x9  = bit32.bxor(x9,  bit32.rrotate(x8  + x11, 19)); x10 = bit32.bxor(x10, bit32.rrotate(x9  + x8,  14))
			x12 = bit32.bxor(x12, bit32.rrotate(x15 + x14, 25)); x13 = bit32.bxor(x13, bit32.rrotate(x12 + x15, 23))
			x14 = bit32.bxor(x14, bit32.rrotate(x13 + x12, 19)); x15 = bit32.bxor(x15, bit32.rrotate(x14 + x13, 14))
			p1 = bit32.band(p1 + x0, 0xFFFFFFFF); p2 = bit32.band(p2 + x5, 0xFFFFFFFF); p3 = bit32.band(p3 + x10, 0xFFFFFFFF); p4 = bit32.band(p4 + x15, 0xFFFFFFFF)
			p5 = bit32.band(p5 + x4, 0xFFFFFFFF); p6 = bit32.band(p6 + x9, 0xFFFFFFFF); p7 = bit32.band(p7 + x14, 0xFFFFFFFF); p8 = bit32.band(p8 + x3, 0xFFFFFFFF)
			p9 = bit32.band(p9 + x8, 0xFFFFFFFF); p10 = bit32.band(p10 + x13, 0xFFFFFFFF); p11 = bit32.band(p11 + x2, 0xFFFFFFFF); p12 = bit32.band(p12 + x7, 0xFFFFFFFF)
			p13 = bit32.band(p13 + x12, 0xFFFFFFFF); p14 = bit32.band(p14 + x1, 0xFFFFFFFF); p15 = bit32.band(p15 + x6, 0xFFFFFFFF); p16 = bit32.band(p16 + x11, 0xFFFFFFFF)
			buffer.writeu32(V, outBase + 960, p1); buffer.writeu32(V, outBase + 960 + 4, p2); buffer.writeu32(V, outBase + 960 + 8, p3); buffer.writeu32(V, outBase + 960 + 12, p4)
			buffer.writeu32(V, outBase + 960 + 16, p5); buffer.writeu32(V, outBase + 960 + 20, p6); buffer.writeu32(V, outBase + 960 + 24, p7); buffer.writeu32(V, outBase + 960 + 28, p8)
			buffer.writeu32(V, outBase + 960 + 32, p9); buffer.writeu32(V, outBase + 960 + 36, p10); buffer.writeu32(V, outBase + 960 + 40, p11); buffer.writeu32(V, outBase + 960 + 44, p12)
			buffer.writeu32(V, outBase + 960 + 48, p13); buffer.writeu32(V, outBase + 960 + 52, p14); buffer.writeu32(V, outBase + 960 + 56, p15); buffer.writeu32(V, outBase + 960 + 60, p16)
		end
		curStep = segEnd + 1
	end
	return pow2, mask, S0, S1, S2, wByte
end

local function runPhase3SliceUnroll(
	V: buffer, S0: buffer, S1: buffer, S2: buffer,
	ypStep: number, stepEnd: number, pow2: number, mask: number, wByte: number
): (number, number, buffer, buffer, buffer, number)
	local curStep = ypStep
	while curStep <= stepEnd and curStep < 2 do
		S0, S1, S2, wByte = ypBlockmixPwxform10_r8_plain(V, curStep * 1024, (curStep + 1) * 1024, S0, S1, S2, wByte)
		curStep = curStep + 1
	end
	if curStep > stepEnd then
		return pow2, mask, S0, S1, S2, wByte
	end

	local p1 = buffer.readu32(V, curStep * 1024 + 960); local p2 = buffer.readu32(V, curStep * 1024 + 960 + 4); local p3 = buffer.readu32(V, curStep * 1024 + 960 + 8); local p4 = buffer.readu32(V, curStep * 1024 + 960 + 12)
	local p5 = buffer.readu32(V, curStep * 1024 + 960 + 16); local p6 = buffer.readu32(V, curStep * 1024 + 960 + 20); local p7 = buffer.readu32(V, curStep * 1024 + 960 + 24); local p8 = buffer.readu32(V, curStep * 1024 + 960 + 28)
	local p9 = buffer.readu32(V, curStep * 1024 + 960 + 32); local p10 = buffer.readu32(V, curStep * 1024 + 960 + 36); local p11 = buffer.readu32(V, curStep * 1024 + 960 + 40); local p12 = buffer.readu32(V, curStep * 1024 + 960 + 44)
	local p13 = buffer.readu32(V, curStep * 1024 + 960 + 48); local p14 = buffer.readu32(V, curStep * 1024 + 960 + 52); local p15 = buffer.readu32(V, curStep * 1024 + 960 + 56); local p16 = buffer.readu32(V, curStep * 1024 + 960 + 60)

	while curStep <= stepEnd do
		while (pow2 * 2) <= curStep do
			pow2 = pow2 * 2
			mask = pow2 - 1
		end
		local segEnd = math.min(stepEnd, pow2 * 2 - 1)
		for step = curStep, segEnd do
			local inBase = step * 1024
			local outBase = inBase + 1024
			local jbase = (bit32.band(p1, mask) + (step - pow2)) * 1024
			p1 = bit32.bxor(p1, buffer.readu32(V, jbase + 960)); p2 = bit32.bxor(p2, buffer.readu32(V, jbase + 960 + 4))
			p3 = bit32.bxor(p3, buffer.readu32(V, jbase + 960 + 8)); p4 = bit32.bxor(p4, buffer.readu32(V, jbase + 960 + 12))
			p5 = bit32.bxor(p5, buffer.readu32(V, jbase + 960 + 16)); p6 = bit32.bxor(p6, buffer.readu32(V, jbase + 960 + 20))
			p7 = bit32.bxor(p7, buffer.readu32(V, jbase + 960 + 24)); p8 = bit32.bxor(p8, buffer.readu32(V, jbase + 960 + 28))
			p9 = bit32.bxor(p9, buffer.readu32(V, jbase + 960 + 32)); p10 = bit32.bxor(p10, buffer.readu32(V, jbase + 960 + 36))
			p11 = bit32.bxor(p11, buffer.readu32(V, jbase + 960 + 40)); p12 = bit32.bxor(p12, buffer.readu32(V, jbase + 960 + 44))
			p13 = bit32.bxor(p13, buffer.readu32(V, jbase + 960 + 48)); p14 = bit32.bxor(p14, buffer.readu32(V, jbase + 960 + 52))
			p15 = bit32.bxor(p15, buffer.readu32(V, jbase + 960 + 56)); p16 = bit32.bxor(p16, buffer.readu32(V, jbase + 960 + 60))

			for blk = 0, 15 do
				local bo = blk * 64
				local io = inBase + bo
				local vo = jbase + bo
				local oo = outBase + bo
				p1 = bit32.bxor(p1, buffer.readu32(V, io), buffer.readu32(V, vo))
				p2 = bit32.bxor(p2, buffer.readu32(V, io + 4), buffer.readu32(V, vo + 4))
				p3 = bit32.bxor(p3, buffer.readu32(V, io + 8), buffer.readu32(V, vo + 8))
				p4 = bit32.bxor(p4, buffer.readu32(V, io + 12), buffer.readu32(V, vo + 12))
				p5 = bit32.bxor(p5, buffer.readu32(V, io + 16), buffer.readu32(V, vo + 16))
				p6 = bit32.bxor(p6, buffer.readu32(V, io + 20), buffer.readu32(V, vo + 20))
				p7 = bit32.bxor(p7, buffer.readu32(V, io + 24), buffer.readu32(V, vo + 24))
				p8 = bit32.bxor(p8, buffer.readu32(V, io + 28), buffer.readu32(V, vo + 28))
				p9 = bit32.bxor(p9, buffer.readu32(V, io + 32), buffer.readu32(V, vo + 32))
				p10 = bit32.bxor(p10, buffer.readu32(V, io + 36), buffer.readu32(V, vo + 36))
				p11 = bit32.bxor(p11, buffer.readu32(V, io + 40), buffer.readu32(V, vo + 40))
				p12 = bit32.bxor(p12, buffer.readu32(V, io + 44), buffer.readu32(V, vo + 44))
				p13 = bit32.bxor(p13, buffer.readu32(V, io + 48), buffer.readu32(V, vo + 48))
				p14 = bit32.bxor(p14, buffer.readu32(V, io + 52), buffer.readu32(V, vo + 52))
				p15 = bit32.bxor(p15, buffer.readu32(V, io + 56), buffer.readu32(V, vo + 56))
				p16 = bit32.bxor(p16, buffer.readu32(V, io + 60), buffer.readu32(V, vo + 60))

				local s0b, s1b, xh0, q0, q1s, mhi, t, ts, c
				-- Round 0
				s0b = bit32.band(p1, 0x7FF0); s1b = bit32.band(p2, 0x7FF0)
				xh0 = bit32.band(p2, 0xFFFF)
				q0 = p1 * xh0; q1s = (p1 * INV_2E32) * (p2 - xh0); mhi = math.floor(q1s)
				t = (q0 + buffer.readu32(S0, s0b)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = math.floor(ts)
				p1 = bit32.bxor((ts - c) * TWO_32, buffer.readu32(S1, s1b))
				p2 = bit32.bxor(mhi + c + buffer.readu32(S0, s0b + 4), buffer.readu32(S1, s1b + 4))
				xh0 = bit32.band(p4, 0xFFFF)
				q0 = p3 * xh0; q1s = (p3 * INV_2E32) * (p4 - xh0); mhi = math.floor(q1s)
				t = (q0 + buffer.readu32(S0, s0b + 8)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = math.floor(ts)
				p3 = bit32.bxor((ts - c) * TWO_32, buffer.readu32(S1, s1b + 8))
				p4 = bit32.bxor(mhi + c + buffer.readu32(S0, s0b + 12), buffer.readu32(S1, s1b + 12))
				buffer.writeu32(S0, wByte, p1); buffer.writeu32(S0, wByte + 4, p2); buffer.writeu32(S0, wByte + 8, p3); buffer.writeu32(S0, wByte + 12, p4)
				s0b = bit32.band(p5, 0x7FF0); s1b = bit32.band(p6, 0x7FF0)
				xh0 = bit32.band(p6, 0xFFFF)
				q0 = p5 * xh0; q1s = (p5 * INV_2E32) * (p6 - xh0); mhi = math.floor(q1s)
				t = (q0 + buffer.readu32(S0, s0b)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = math.floor(ts)
				p5 = bit32.bxor((ts - c) * TWO_32, buffer.readu32(S1, s1b))
				p6 = bit32.bxor(mhi + c + buffer.readu32(S0, s0b + 4), buffer.readu32(S1, s1b + 4))
				xh0 = bit32.band(p8, 0xFFFF)
				q0 = p7 * xh0; q1s = (p7 * INV_2E32) * (p8 - xh0); mhi = math.floor(q1s)
				t = (q0 + buffer.readu32(S0, s0b + 8)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = math.floor(ts)
				p7 = bit32.bxor((ts - c) * TWO_32, buffer.readu32(S1, s1b + 8))
				p8 = bit32.bxor(mhi + c + buffer.readu32(S0, s0b + 12), buffer.readu32(S1, s1b + 12))
				buffer.writeu32(S1, wByte, p5); buffer.writeu32(S1, wByte + 4, p6); buffer.writeu32(S1, wByte + 8, p7); buffer.writeu32(S1, wByte + 12, p8)
				s0b = bit32.band(p9, 0x7FF0); s1b = bit32.band(p10, 0x7FF0)
				xh0 = bit32.band(p10, 0xFFFF)
				q0 = p9 * xh0; q1s = (p9 * INV_2E32) * (p10 - xh0); mhi = math.floor(q1s)
				t = (q0 + buffer.readu32(S0, s0b)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = math.floor(ts)
				p9 = bit32.bxor((ts - c) * TWO_32, buffer.readu32(S1, s1b))
				p10 = bit32.bxor(mhi + c + buffer.readu32(S0, s0b + 4), buffer.readu32(S1, s1b + 4))
				xh0 = bit32.band(p12, 0xFFFF)
				q0 = p11 * xh0; q1s = (p11 * INV_2E32) * (p12 - xh0); mhi = math.floor(q1s)
				t = (q0 + buffer.readu32(S0, s0b + 8)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = math.floor(ts)
				p11 = bit32.bxor((ts - c) * TWO_32, buffer.readu32(S1, s1b + 8))
				p12 = bit32.bxor(mhi + c + buffer.readu32(S0, s0b + 12), buffer.readu32(S1, s1b + 12))
				buffer.writeu32(S0, wByte + 16, p9); buffer.writeu32(S0, wByte + 16 + 4, p10); buffer.writeu32(S0, wByte + 16 + 8, p11); buffer.writeu32(S0, wByte + 16 + 12, p12)
				s0b = bit32.band(p13, 0x7FF0); s1b = bit32.band(p14, 0x7FF0)
				xh0 = bit32.band(p14, 0xFFFF)
				q0 = p13 * xh0; q1s = (p13 * INV_2E32) * (p14 - xh0); mhi = math.floor(q1s)
				t = (q0 + buffer.readu32(S0, s0b)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = math.floor(ts)
				p13 = bit32.bxor((ts - c) * TWO_32, buffer.readu32(S1, s1b))
				p14 = bit32.bxor(mhi + c + buffer.readu32(S0, s0b + 4), buffer.readu32(S1, s1b + 4))
				xh0 = bit32.band(p16, 0xFFFF)
				q0 = p15 * xh0; q1s = (p15 * INV_2E32) * (p16 - xh0); mhi = math.floor(q1s)
				t = (q0 + buffer.readu32(S0, s0b + 8)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = math.floor(ts)
				p15 = bit32.bxor((ts - c) * TWO_32, buffer.readu32(S1, s1b + 8))
				p16 = bit32.bxor(mhi + c + buffer.readu32(S0, s0b + 12), buffer.readu32(S1, s1b + 12))
				buffer.writeu32(S1, wByte + 16, p13); buffer.writeu32(S1, wByte + 16 + 4, p14); buffer.writeu32(S1, wByte + 16 + 8, p15); buffer.writeu32(S1, wByte + 16 + 12, p16)
				-- Round 1
				s0b = bit32.band(p1, 0x7FF0); s1b = bit32.band(p2, 0x7FF0)
				xh0 = bit32.band(p2, 0xFFFF)
				q0 = p1 * xh0; q1s = (p1 * INV_2E32) * (p2 - xh0); mhi = math.floor(q1s)
				t = (q0 + buffer.readu32(S0, s0b)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = math.floor(ts)
				p1 = bit32.bxor((ts - c) * TWO_32, buffer.readu32(S1, s1b))
				p2 = bit32.bxor(mhi + c + buffer.readu32(S0, s0b + 4), buffer.readu32(S1, s1b + 4))
				xh0 = bit32.band(p4, 0xFFFF)
				q0 = p3 * xh0; q1s = (p3 * INV_2E32) * (p4 - xh0); mhi = math.floor(q1s)
				t = (q0 + buffer.readu32(S0, s0b + 8)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = math.floor(ts)
				p3 = bit32.bxor((ts - c) * TWO_32, buffer.readu32(S1, s1b + 8))
				p4 = bit32.bxor(mhi + c + buffer.readu32(S0, s0b + 12), buffer.readu32(S1, s1b + 12))
				buffer.writeu32(S0, wByte + 32, p1); buffer.writeu32(S0, wByte + 32 + 4, p2); buffer.writeu32(S0, wByte + 32 + 8, p3); buffer.writeu32(S0, wByte + 32 + 12, p4)
				s0b = bit32.band(p5, 0x7FF0); s1b = bit32.band(p6, 0x7FF0)
				xh0 = bit32.band(p6, 0xFFFF)
				q0 = p5 * xh0; q1s = (p5 * INV_2E32) * (p6 - xh0); mhi = math.floor(q1s)
				t = (q0 + buffer.readu32(S0, s0b)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = math.floor(ts)
				p5 = bit32.bxor((ts - c) * TWO_32, buffer.readu32(S1, s1b))
				p6 = bit32.bxor(mhi + c + buffer.readu32(S0, s0b + 4), buffer.readu32(S1, s1b + 4))
				xh0 = bit32.band(p8, 0xFFFF)
				q0 = p7 * xh0; q1s = (p7 * INV_2E32) * (p8 - xh0); mhi = math.floor(q1s)
				t = (q0 + buffer.readu32(S0, s0b + 8)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = math.floor(ts)
				p7 = bit32.bxor((ts - c) * TWO_32, buffer.readu32(S1, s1b + 8))
				p8 = bit32.bxor(mhi + c + buffer.readu32(S0, s0b + 12), buffer.readu32(S1, s1b + 12))
				buffer.writeu32(S1, wByte + 32, p5); buffer.writeu32(S1, wByte + 32 + 4, p6); buffer.writeu32(S1, wByte + 32 + 8, p7); buffer.writeu32(S1, wByte + 32 + 12, p8)
				s0b = bit32.band(p9, 0x7FF0); s1b = bit32.band(p10, 0x7FF0)
				xh0 = bit32.band(p10, 0xFFFF)
				q0 = p9 * xh0; q1s = (p9 * INV_2E32) * (p10 - xh0); mhi = math.floor(q1s)
				t = (q0 + buffer.readu32(S0, s0b)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = math.floor(ts)
				p9 = bit32.bxor((ts - c) * TWO_32, buffer.readu32(S1, s1b))
				p10 = bit32.bxor(mhi + c + buffer.readu32(S0, s0b + 4), buffer.readu32(S1, s1b + 4))
				xh0 = bit32.band(p12, 0xFFFF)
				q0 = p11 * xh0; q1s = (p11 * INV_2E32) * (p12 - xh0); mhi = math.floor(q1s)
				t = (q0 + buffer.readu32(S0, s0b + 8)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = math.floor(ts)
				p11 = bit32.bxor((ts - c) * TWO_32, buffer.readu32(S1, s1b + 8))
				p12 = bit32.bxor(mhi + c + buffer.readu32(S0, s0b + 12), buffer.readu32(S1, s1b + 12))
				s0b = bit32.band(p13, 0x7FF0); s1b = bit32.band(p14, 0x7FF0)
				xh0 = bit32.band(p14, 0xFFFF)
				q0 = p13 * xh0; q1s = (p13 * INV_2E32) * (p14 - xh0); mhi = math.floor(q1s)
				t = (q0 + buffer.readu32(S0, s0b)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = math.floor(ts)
				p13 = bit32.bxor((ts - c) * TWO_32, buffer.readu32(S1, s1b))
				p14 = bit32.bxor(mhi + c + buffer.readu32(S0, s0b + 4), buffer.readu32(S1, s1b + 4))
				xh0 = bit32.band(p16, 0xFFFF)
				q0 = p15 * xh0; q1s = (p15 * INV_2E32) * (p16 - xh0); mhi = math.floor(q1s)
				t = (q0 + buffer.readu32(S0, s0b + 8)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = math.floor(ts)
				p15 = bit32.bxor((ts - c) * TWO_32, buffer.readu32(S1, s1b + 8))
				p16 = bit32.bxor(mhi + c + buffer.readu32(S0, s0b + 12), buffer.readu32(S1, s1b + 12))
				-- Round 2
				s0b = bit32.band(p1, 0x7FF0); s1b = bit32.band(p2, 0x7FF0)
				xh0 = bit32.band(p2, 0xFFFF)
				q0 = p1 * xh0; q1s = (p1 * INV_2E32) * (p2 - xh0); mhi = math.floor(q1s)
				t = (q0 + buffer.readu32(S0, s0b)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = math.floor(ts)
				p1 = bit32.bxor((ts - c) * TWO_32, buffer.readu32(S1, s1b))
				p2 = bit32.bxor(mhi + c + buffer.readu32(S0, s0b + 4), buffer.readu32(S1, s1b + 4))
				xh0 = bit32.band(p4, 0xFFFF)
				q0 = p3 * xh0; q1s = (p3 * INV_2E32) * (p4 - xh0); mhi = math.floor(q1s)
				t = (q0 + buffer.readu32(S0, s0b + 8)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = math.floor(ts)
				p3 = bit32.bxor((ts - c) * TWO_32, buffer.readu32(S1, s1b + 8))
				p4 = bit32.bxor(mhi + c + buffer.readu32(S0, s0b + 12), buffer.readu32(S1, s1b + 12))
				buffer.writeu32(S0, wByte + 48, p1); buffer.writeu32(S0, wByte + 48 + 4, p2); buffer.writeu32(S0, wByte + 48 + 8, p3); buffer.writeu32(S0, wByte + 48 + 12, p4)
				s0b = bit32.band(p5, 0x7FF0); s1b = bit32.band(p6, 0x7FF0)
				xh0 = bit32.band(p6, 0xFFFF)
				q0 = p5 * xh0; q1s = (p5 * INV_2E32) * (p6 - xh0); mhi = math.floor(q1s)
				t = (q0 + buffer.readu32(S0, s0b)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = math.floor(ts)
				p5 = bit32.bxor((ts - c) * TWO_32, buffer.readu32(S1, s1b))
				p6 = bit32.bxor(mhi + c + buffer.readu32(S0, s0b + 4), buffer.readu32(S1, s1b + 4))
				xh0 = bit32.band(p8, 0xFFFF)
				q0 = p7 * xh0; q1s = (p7 * INV_2E32) * (p8 - xh0); mhi = math.floor(q1s)
				t = (q0 + buffer.readu32(S0, s0b + 8)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = math.floor(ts)
				p7 = bit32.bxor((ts - c) * TWO_32, buffer.readu32(S1, s1b + 8))
				p8 = bit32.bxor(mhi + c + buffer.readu32(S0, s0b + 12), buffer.readu32(S1, s1b + 12))
				buffer.writeu32(S1, wByte + 48, p5); buffer.writeu32(S1, wByte + 48 + 4, p6); buffer.writeu32(S1, wByte + 48 + 8, p7); buffer.writeu32(S1, wByte + 48 + 12, p8)
				s0b = bit32.band(p9, 0x7FF0); s1b = bit32.band(p10, 0x7FF0)
				xh0 = bit32.band(p10, 0xFFFF)
				q0 = p9 * xh0; q1s = (p9 * INV_2E32) * (p10 - xh0); mhi = math.floor(q1s)
				t = (q0 + buffer.readu32(S0, s0b)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = math.floor(ts)
				p9 = bit32.bxor((ts - c) * TWO_32, buffer.readu32(S1, s1b))
				p10 = bit32.bxor(mhi + c + buffer.readu32(S0, s0b + 4), buffer.readu32(S1, s1b + 4))
				xh0 = bit32.band(p12, 0xFFFF)
				q0 = p11 * xh0; q1s = (p11 * INV_2E32) * (p12 - xh0); mhi = math.floor(q1s)
				t = (q0 + buffer.readu32(S0, s0b + 8)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = math.floor(ts)
				p11 = bit32.bxor((ts - c) * TWO_32, buffer.readu32(S1, s1b + 8))
				p12 = bit32.bxor(mhi + c + buffer.readu32(S0, s0b + 12), buffer.readu32(S1, s1b + 12))
				s0b = bit32.band(p13, 0x7FF0); s1b = bit32.band(p14, 0x7FF0)
				xh0 = bit32.band(p14, 0xFFFF)
				q0 = p13 * xh0; q1s = (p13 * INV_2E32) * (p14 - xh0); mhi = math.floor(q1s)
				t = (q0 + buffer.readu32(S0, s0b)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = math.floor(ts)
				p13 = bit32.bxor((ts - c) * TWO_32, buffer.readu32(S1, s1b))
				p14 = bit32.bxor(mhi + c + buffer.readu32(S0, s0b + 4), buffer.readu32(S1, s1b + 4))
				xh0 = bit32.band(p16, 0xFFFF)
				q0 = p15 * xh0; q1s = (p15 * INV_2E32) * (p16 - xh0); mhi = math.floor(q1s)
				t = (q0 + buffer.readu32(S0, s0b + 8)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = math.floor(ts)
				p15 = bit32.bxor((ts - c) * TWO_32, buffer.readu32(S1, s1b + 8))
				p16 = bit32.bxor(mhi + c + buffer.readu32(S0, s0b + 12), buffer.readu32(S1, s1b + 12))
				S0, S1, S2 = S2, S0, S1
				wByte = bit32.band(wByte + 64, 32767)
				if blk < 15 then
					buffer.writeu32(V, oo, p1); buffer.writeu32(V, oo + 4, p2); buffer.writeu32(V, oo + 8, p3); buffer.writeu32(V, oo + 12, p4)
					buffer.writeu32(V, oo + 16, p5); buffer.writeu32(V, oo + 20, p6); buffer.writeu32(V, oo + 24, p7); buffer.writeu32(V, oo + 28, p8)
					buffer.writeu32(V, oo + 32, p9); buffer.writeu32(V, oo + 36, p10); buffer.writeu32(V, oo + 40, p11); buffer.writeu32(V, oo + 44, p12)
					buffer.writeu32(V, oo + 48, p13); buffer.writeu32(V, oo + 52, p14); buffer.writeu32(V, oo + 56, p15); buffer.writeu32(V, oo + 60, p16)
				end
			end

			local x0, x1, x2, x3   = p1,  p14, p11, p8
			local x4, x5, x6, x7   = p5,  p2,  p15, p12
			local x8, x9, x10, x11 = p9,  p6,  p3,  p16
			local x12, x13, x14, x15 = p13, p10,  p7,  p4
			x4  = bit32.bxor(x4,  bit32.rrotate(x0  + x12, 25)); x8  = bit32.bxor(x8,  bit32.rrotate(x4  + x0,  23))
			x12 = bit32.bxor(x12, bit32.rrotate(x8  + x4,  19)); x0  = bit32.bxor(x0,  bit32.rrotate(x12 + x8,  14))
			x9  = bit32.bxor(x9,  bit32.rrotate(x5  + x1,  25)); x13 = bit32.bxor(x13, bit32.rrotate(x9  + x5,  23))
			x1  = bit32.bxor(x1,  bit32.rrotate(x13 + x9,  19)); x5  = bit32.bxor(x5,  bit32.rrotate(x1  + x13, 14))
			x14 = bit32.bxor(x14, bit32.rrotate(x10 + x6,  25)); x2  = bit32.bxor(x2,  bit32.rrotate(x14 + x10, 23))
			x6  = bit32.bxor(x6,  bit32.rrotate(x2  + x14, 19)); x10 = bit32.bxor(x10, bit32.rrotate(x6  + x2,  14))
			x3  = bit32.bxor(x3,  bit32.rrotate(x15 + x11, 25)); x7  = bit32.bxor(x7,  bit32.rrotate(x3  + x15, 23))
			x11 = bit32.bxor(x11, bit32.rrotate(x7  + x3,  19)); x15 = bit32.bxor(x15, bit32.rrotate(x11 + x7,  14))
			x1  = bit32.bxor(x1,  bit32.rrotate(x0  + x3,  25)); x2  = bit32.bxor(x2,  bit32.rrotate(x1  + x0,  23))
			x3  = bit32.bxor(x3,  bit32.rrotate(x2  + x1,  19)); x0  = bit32.bxor(x0,  bit32.rrotate(x3  + x2,  14))
			x6  = bit32.bxor(x6,  bit32.rrotate(x5  + x4,  25)); x7  = bit32.bxor(x7,  bit32.rrotate(x6  + x5,  23))
			x4  = bit32.bxor(x4,  bit32.rrotate(x7  + x6,  19)); x5  = bit32.bxor(x5,  bit32.rrotate(x4  + x7,  14))
			x11 = bit32.bxor(x11, bit32.rrotate(x10 + x9,  25)); x8  = bit32.bxor(x8,  bit32.rrotate(x11 + x10, 23))
			x9  = bit32.bxor(x9,  bit32.rrotate(x8  + x11, 19)); x10 = bit32.bxor(x10, bit32.rrotate(x9  + x8,  14))
			x12 = bit32.bxor(x12, bit32.rrotate(x15 + x14, 25)); x13 = bit32.bxor(x13, bit32.rrotate(x12 + x15, 23))
			x14 = bit32.bxor(x14, bit32.rrotate(x13 + x12, 19)); x15 = bit32.bxor(x15, bit32.rrotate(x14 + x13, 14))
			p1 = bit32.band(p1 + x0, 0xFFFFFFFF); p2 = bit32.band(p2 + x5, 0xFFFFFFFF); p3 = bit32.band(p3 + x10, 0xFFFFFFFF); p4 = bit32.band(p4 + x15, 0xFFFFFFFF)
			p5 = bit32.band(p5 + x4, 0xFFFFFFFF); p6 = bit32.band(p6 + x9, 0xFFFFFFFF); p7 = bit32.band(p7 + x14, 0xFFFFFFFF); p8 = bit32.band(p8 + x3, 0xFFFFFFFF)
			p9 = bit32.band(p9 + x8, 0xFFFFFFFF); p10 = bit32.band(p10 + x13, 0xFFFFFFFF); p11 = bit32.band(p11 + x2, 0xFFFFFFFF); p12 = bit32.band(p12 + x7, 0xFFFFFFFF)
			p13 = bit32.band(p13 + x12, 0xFFFFFFFF); p14 = bit32.band(p14 + x1, 0xFFFFFFFF); p15 = bit32.band(p15 + x6, 0xFFFFFFFF); p16 = bit32.band(p16 + x11, 0xFFFFFFFF)
			buffer.writeu32(V, outBase + 960, p1); buffer.writeu32(V, outBase + 960 + 4, p2); buffer.writeu32(V, outBase + 960 + 8, p3); buffer.writeu32(V, outBase + 960 + 12, p4)
			buffer.writeu32(V, outBase + 960 + 16, p5); buffer.writeu32(V, outBase + 960 + 20, p6); buffer.writeu32(V, outBase + 960 + 24, p7); buffer.writeu32(V, outBase + 960 + 28, p8)
			buffer.writeu32(V, outBase + 960 + 32, p9); buffer.writeu32(V, outBase + 960 + 36, p10); buffer.writeu32(V, outBase + 960 + 40, p11); buffer.writeu32(V, outBase + 960 + 44, p12)
			buffer.writeu32(V, outBase + 960 + 48, p13); buffer.writeu32(V, outBase + 960 + 52, p14); buffer.writeu32(V, outBase + 960 + 56, p15); buffer.writeu32(V, outBase + 960 + 60, p16)
		end
		curStep = segEnd + 1
	end
	return pow2, mask, S0, S1, S2, wByte
end

local function runPhase4Terminal683(
	V: buffer, X: buffer, S0: buffer, S1: buffer, S2: buffer, wByte: number
): (buffer, buffer, buffer, number)
	local p1 = buffer.readu32(X, 960); local p2 = buffer.readu32(X, 960 + 4); local p3 = buffer.readu32(X, 960 + 8); local p4 = buffer.readu32(X, 960 + 12)
	local p5 = buffer.readu32(X, 960 + 16); local p6 = buffer.readu32(X, 960 + 20); local p7 = buffer.readu32(X, 960 + 24); local p8 = buffer.readu32(X, 960 + 28)
	local p9 = buffer.readu32(X, 960 + 32); local p10 = buffer.readu32(X, 960 + 36); local p11 = buffer.readu32(X, 960 + 40); local p12 = buffer.readu32(X, 960 + 44)
	local p13 = buffer.readu32(X, 960 + 48); local p14 = buffer.readu32(X, 960 + 52); local p15 = buffer.readu32(X, 960 + 56); local p16 = buffer.readu32(X, 960 + 60)
	local jbase = bit32.band(p1, 2047) * 1024
	p1 = bit32.bxor(p1, buffer.readu32(V, jbase + 960)); p2 = bit32.bxor(p2, buffer.readu32(V, jbase + 960 + 4))
	p3 = bit32.bxor(p3, buffer.readu32(V, jbase + 960 + 8)); p4 = bit32.bxor(p4, buffer.readu32(V, jbase + 960 + 12))
	p5 = bit32.bxor(p5, buffer.readu32(V, jbase + 960 + 16)); p6 = bit32.bxor(p6, buffer.readu32(V, jbase + 960 + 20))
	p7 = bit32.bxor(p7, buffer.readu32(V, jbase + 960 + 24)); p8 = bit32.bxor(p8, buffer.readu32(V, jbase + 960 + 28))
	p9 = bit32.bxor(p9, buffer.readu32(V, jbase + 960 + 32)); p10 = bit32.bxor(p10, buffer.readu32(V, jbase + 960 + 36))
	p11 = bit32.bxor(p11, buffer.readu32(V, jbase + 960 + 40)); p12 = bit32.bxor(p12, buffer.readu32(V, jbase + 960 + 44))
	p13 = bit32.bxor(p13, buffer.readu32(V, jbase + 960 + 48)); p14 = bit32.bxor(p14, buffer.readu32(V, jbase + 960 + 52))
	p15 = bit32.bxor(p15, buffer.readu32(V, jbase + 960 + 56)); p16 = bit32.bxor(p16, buffer.readu32(V, jbase + 960 + 60))
	for blk = 0, 15 do
		local bo = blk * 64
		local vo = jbase + bo
		p1 = bit32.bxor(p1, buffer.readu32(X, bo), buffer.readu32(V, vo))
		p2 = bit32.bxor(p2, buffer.readu32(X, bo + 4), buffer.readu32(V, vo + 4))
		p3 = bit32.bxor(p3, buffer.readu32(X, bo + 8), buffer.readu32(V, vo + 8))
		p4 = bit32.bxor(p4, buffer.readu32(X, bo + 12), buffer.readu32(V, vo + 12))
		p5 = bit32.bxor(p5, buffer.readu32(X, bo + 16), buffer.readu32(V, vo + 16))
		p6 = bit32.bxor(p6, buffer.readu32(X, bo + 20), buffer.readu32(V, vo + 20))
		p7 = bit32.bxor(p7, buffer.readu32(X, bo + 24), buffer.readu32(V, vo + 24))
		p8 = bit32.bxor(p8, buffer.readu32(X, bo + 28), buffer.readu32(V, vo + 28))
		p9 = bit32.bxor(p9, buffer.readu32(X, bo + 32), buffer.readu32(V, vo + 32))
		p10 = bit32.bxor(p10, buffer.readu32(X, bo + 36), buffer.readu32(V, vo + 36))
		p11 = bit32.bxor(p11, buffer.readu32(X, bo + 40), buffer.readu32(V, vo + 40))
		p12 = bit32.bxor(p12, buffer.readu32(X, bo + 44), buffer.readu32(V, vo + 44))
		p13 = bit32.bxor(p13, buffer.readu32(X, bo + 48), buffer.readu32(V, vo + 48))
		p14 = bit32.bxor(p14, buffer.readu32(X, bo + 52), buffer.readu32(V, vo + 52))
		p15 = bit32.bxor(p15, buffer.readu32(X, bo + 56), buffer.readu32(V, vo + 56))
		p16 = bit32.bxor(p16, buffer.readu32(X, bo + 60), buffer.readu32(V, vo + 60))
		local s0b, s1b, xh0, q0, q1s, mhi, t, ts, c
		s0b = bit32.band(p1, 0x7FF0); s1b = bit32.band(p2, 0x7FF0)
		xh0 = bit32.band(p2, 0xFFFF)
		q0 = p1 * xh0; q1s = (p1 * INV_2E32) * (p2 - xh0); mhi = math.floor(q1s)
		t = (q0 + buffer.readu32(S0, s0b)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = math.floor(ts)
		p1 = bit32.bxor((ts - c) * TWO_32, buffer.readu32(S1, s1b))
		p2 = bit32.bxor(mhi + c + buffer.readu32(S0, s0b + 4), buffer.readu32(S1, s1b + 4))
		xh0 = bit32.band(p4, 0xFFFF)
		q0 = p3 * xh0; q1s = (p3 * INV_2E32) * (p4 - xh0); mhi = math.floor(q1s)
		t = (q0 + buffer.readu32(S0, s0b + 8)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = math.floor(ts)
		p3 = bit32.bxor((ts - c) * TWO_32, buffer.readu32(S1, s1b + 8))
		p4 = bit32.bxor(mhi + c + buffer.readu32(S0, s0b + 12), buffer.readu32(S1, s1b + 12))
		buffer.writeu32(S0, wByte, p1); buffer.writeu32(S0, wByte + 4, p2); buffer.writeu32(S0, wByte + 8, p3); buffer.writeu32(S0, wByte + 12, p4)
		s0b = bit32.band(p5, 0x7FF0); s1b = bit32.band(p6, 0x7FF0)
		xh0 = bit32.band(p6, 0xFFFF)
		q0 = p5 * xh0; q1s = (p5 * INV_2E32) * (p6 - xh0); mhi = math.floor(q1s)
		t = (q0 + buffer.readu32(S0, s0b)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = math.floor(ts)
		p5 = bit32.bxor((ts - c) * TWO_32, buffer.readu32(S1, s1b))
		p6 = bit32.bxor(mhi + c + buffer.readu32(S0, s0b + 4), buffer.readu32(S1, s1b + 4))
		xh0 = bit32.band(p8, 0xFFFF)
		q0 = p7 * xh0; q1s = (p7 * INV_2E32) * (p8 - xh0); mhi = math.floor(q1s)
		t = (q0 + buffer.readu32(S0, s0b + 8)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = math.floor(ts)
		p7 = bit32.bxor((ts - c) * TWO_32, buffer.readu32(S1, s1b + 8))
		p8 = bit32.bxor(mhi + c + buffer.readu32(S0, s0b + 12), buffer.readu32(S1, s1b + 12))
		buffer.writeu32(S1, wByte, p5); buffer.writeu32(S1, wByte + 4, p6); buffer.writeu32(S1, wByte + 8, p7); buffer.writeu32(S1, wByte + 12, p8)
		s0b = bit32.band(p9, 0x7FF0); s1b = bit32.band(p10, 0x7FF0)
		xh0 = bit32.band(p10, 0xFFFF)
		q0 = p9 * xh0; q1s = (p9 * INV_2E32) * (p10 - xh0); mhi = math.floor(q1s)
		t = (q0 + buffer.readu32(S0, s0b)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = math.floor(ts)
		p9 = bit32.bxor((ts - c) * TWO_32, buffer.readu32(S1, s1b))
		p10 = bit32.bxor(mhi + c + buffer.readu32(S0, s0b + 4), buffer.readu32(S1, s1b + 4))
		xh0 = bit32.band(p12, 0xFFFF)
		q0 = p11 * xh0; q1s = (p11 * INV_2E32) * (p12 - xh0); mhi = math.floor(q1s)
		t = (q0 + buffer.readu32(S0, s0b + 8)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = math.floor(ts)
		p11 = bit32.bxor((ts - c) * TWO_32, buffer.readu32(S1, s1b + 8))
		p12 = bit32.bxor(mhi + c + buffer.readu32(S0, s0b + 12), buffer.readu32(S1, s1b + 12))
		buffer.writeu32(S0, wByte + 16, p9); buffer.writeu32(S0, wByte + 16 + 4, p10); buffer.writeu32(S0, wByte + 16 + 8, p11); buffer.writeu32(S0, wByte + 16 + 12, p12)
		s0b = bit32.band(p13, 0x7FF0); s1b = bit32.band(p14, 0x7FF0)
		xh0 = bit32.band(p14, 0xFFFF)
		q0 = p13 * xh0; q1s = (p13 * INV_2E32) * (p14 - xh0); mhi = math.floor(q1s)
		t = (q0 + buffer.readu32(S0, s0b)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = math.floor(ts)
		p13 = bit32.bxor((ts - c) * TWO_32, buffer.readu32(S1, s1b))
		p14 = bit32.bxor(mhi + c + buffer.readu32(S0, s0b + 4), buffer.readu32(S1, s1b + 4))
		xh0 = bit32.band(p16, 0xFFFF)
		q0 = p15 * xh0; q1s = (p15 * INV_2E32) * (p16 - xh0); mhi = math.floor(q1s)
		t = (q0 + buffer.readu32(S0, s0b + 8)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = math.floor(ts)
		p15 = bit32.bxor((ts - c) * TWO_32, buffer.readu32(S1, s1b + 8))
		p16 = bit32.bxor(mhi + c + buffer.readu32(S0, s0b + 12), buffer.readu32(S1, s1b + 12))
		buffer.writeu32(S1, wByte + 16, p13); buffer.writeu32(S1, wByte + 16 + 4, p14); buffer.writeu32(S1, wByte + 16 + 8, p15); buffer.writeu32(S1, wByte + 16 + 12, p16)
		local wR = wByte + 32
		for _ = 1, 2 do
			s0b = bit32.band(p1, 0x7FF0); s1b = bit32.band(p2, 0x7FF0)
			xh0 = bit32.band(p2, 0xFFFF)
			q0 = p1 * xh0; q1s = (p1 * INV_2E32) * (p2 - xh0); mhi = math.floor(q1s)
			t = (q0 + buffer.readu32(S0, s0b)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = math.floor(ts)
			p1 = bit32.bxor((ts - c) * TWO_32, buffer.readu32(S1, s1b))
			p2 = bit32.bxor(mhi + c + buffer.readu32(S0, s0b + 4), buffer.readu32(S1, s1b + 4))
			xh0 = bit32.band(p4, 0xFFFF)
			q0 = p3 * xh0; q1s = (p3 * INV_2E32) * (p4 - xh0); mhi = math.floor(q1s)
			t = (q0 + buffer.readu32(S0, s0b + 8)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = math.floor(ts)
			p3 = bit32.bxor((ts - c) * TWO_32, buffer.readu32(S1, s1b + 8))
			p4 = bit32.bxor(mhi + c + buffer.readu32(S0, s0b + 12), buffer.readu32(S1, s1b + 12))
			buffer.writeu32(S0, wR, p1); buffer.writeu32(S0, wR + 4, p2); buffer.writeu32(S0, wR + 8, p3); buffer.writeu32(S0, wR + 12, p4)
			s0b = bit32.band(p5, 0x7FF0); s1b = bit32.band(p6, 0x7FF0)
			xh0 = bit32.band(p6, 0xFFFF)
			q0 = p5 * xh0; q1s = (p5 * INV_2E32) * (p6 - xh0); mhi = math.floor(q1s)
			t = (q0 + buffer.readu32(S0, s0b)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = math.floor(ts)
			p5 = bit32.bxor((ts - c) * TWO_32, buffer.readu32(S1, s1b))
			p6 = bit32.bxor(mhi + c + buffer.readu32(S0, s0b + 4), buffer.readu32(S1, s1b + 4))
			xh0 = bit32.band(p8, 0xFFFF)
			q0 = p7 * xh0; q1s = (p7 * INV_2E32) * (p8 - xh0); mhi = math.floor(q1s)
			t = (q0 + buffer.readu32(S0, s0b + 8)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = math.floor(ts)
			p7 = bit32.bxor((ts - c) * TWO_32, buffer.readu32(S1, s1b + 8))
			p8 = bit32.bxor(mhi + c + buffer.readu32(S0, s0b + 12), buffer.readu32(S1, s1b + 12))
			buffer.writeu32(S1, wR, p5); buffer.writeu32(S1, wR + 4, p6); buffer.writeu32(S1, wR + 8, p7); buffer.writeu32(S1, wR + 12, p8)
			s0b = bit32.band(p9, 0x7FF0); s1b = bit32.band(p10, 0x7FF0)
			xh0 = bit32.band(p10, 0xFFFF)
			q0 = p9 * xh0; q1s = (p9 * INV_2E32) * (p10 - xh0); mhi = math.floor(q1s)
			t = (q0 + buffer.readu32(S0, s0b)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = math.floor(ts)
			p9 = bit32.bxor((ts - c) * TWO_32, buffer.readu32(S1, s1b))
			p10 = bit32.bxor(mhi + c + buffer.readu32(S0, s0b + 4), buffer.readu32(S1, s1b + 4))
			xh0 = bit32.band(p12, 0xFFFF)
			q0 = p11 * xh0; q1s = (p11 * INV_2E32) * (p12 - xh0); mhi = math.floor(q1s)
			t = (q0 + buffer.readu32(S0, s0b + 8)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = math.floor(ts)
			p11 = bit32.bxor((ts - c) * TWO_32, buffer.readu32(S1, s1b + 8))
			p12 = bit32.bxor(mhi + c + buffer.readu32(S0, s0b + 12), buffer.readu32(S1, s1b + 12))
			s0b = bit32.band(p13, 0x7FF0); s1b = bit32.band(p14, 0x7FF0)
			xh0 = bit32.band(p14, 0xFFFF)
			q0 = p13 * xh0; q1s = (p13 * INV_2E32) * (p14 - xh0); mhi = math.floor(q1s)
			t = (q0 + buffer.readu32(S0, s0b)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = math.floor(ts)
			p13 = bit32.bxor((ts - c) * TWO_32, buffer.readu32(S1, s1b))
			p14 = bit32.bxor(mhi + c + buffer.readu32(S0, s0b + 4), buffer.readu32(S1, s1b + 4))
			xh0 = bit32.band(p16, 0xFFFF)
			q0 = p15 * xh0; q1s = (p15 * INV_2E32) * (p16 - xh0); mhi = math.floor(q1s)
			t = (q0 + buffer.readu32(S0, s0b + 8)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = math.floor(ts)
			p15 = bit32.bxor((ts - c) * TWO_32, buffer.readu32(S1, s1b + 8))
			p16 = bit32.bxor(mhi + c + buffer.readu32(S0, s0b + 12), buffer.readu32(S1, s1b + 12))
			wR = wR + 16
		end
		S0, S1, S2 = S2, S0, S1
		wByte = bit32.band(wByte + 64, 32767)
	end
	local x0, x1, x2, x3   = p1,  p14, p11, p8
	local x4, x5, x6, x7   = p5,  p2,  p15, p12
	local x8, x9, x10, x11 = p9,  p6,  p3,  p16
	local x12, x13, x14, x15 = p13, p10,  p7,  p4
	x4  = bit32.bxor(x4,  bit32.rrotate(x0  + x12, 25)); x8  = bit32.bxor(x8,  bit32.rrotate(x4  + x0,  23))
	x12 = bit32.bxor(x12, bit32.rrotate(x8  + x4,  19)); x0  = bit32.bxor(x0,  bit32.rrotate(x12 + x8,  14))
	x9  = bit32.bxor(x9,  bit32.rrotate(x5  + x1,  25)); x13 = bit32.bxor(x13, bit32.rrotate(x9  + x5,  23))
	x1  = bit32.bxor(x1,  bit32.rrotate(x13 + x9,  19)); x5  = bit32.bxor(x5,  bit32.rrotate(x1  + x13, 14))
	x14 = bit32.bxor(x14, bit32.rrotate(x10 + x6,  25)); x2  = bit32.bxor(x2,  bit32.rrotate(x14 + x10, 23))
	x6  = bit32.bxor(x6,  bit32.rrotate(x2  + x14, 19)); x10 = bit32.bxor(x10, bit32.rrotate(x6  + x2,  14))
	x3  = bit32.bxor(x3,  bit32.rrotate(x15 + x11, 25)); x7  = bit32.bxor(x7,  bit32.rrotate(x3  + x15, 23))
	x11 = bit32.bxor(x11, bit32.rrotate(x7  + x3,  19)); x15 = bit32.bxor(x15, bit32.rrotate(x11 + x7,  14))
	x1  = bit32.bxor(x1,  bit32.rrotate(x0  + x3,  25)); x2  = bit32.bxor(x2,  bit32.rrotate(x1  + x0,  23))
	x3  = bit32.bxor(x3,  bit32.rrotate(x2  + x1,  19)); x0  = bit32.bxor(x0,  bit32.rrotate(x3  + x2,  14))
	x6  = bit32.bxor(x6,  bit32.rrotate(x5  + x4,  25)); x7  = bit32.bxor(x7,  bit32.rrotate(x6  + x5,  23))
	x4  = bit32.bxor(x4,  bit32.rrotate(x7  + x6,  19)); x5  = bit32.bxor(x5,  bit32.rrotate(x4  + x7,  14))
	x11 = bit32.bxor(x11, bit32.rrotate(x10 + x9,  25)); x8  = bit32.bxor(x8,  bit32.rrotate(x11 + x10, 23))
	x9  = bit32.bxor(x9,  bit32.rrotate(x8  + x11, 19)); x10 = bit32.bxor(x10, bit32.rrotate(x9  + x8,  14))
	x12 = bit32.bxor(x12, bit32.rrotate(x15 + x14, 25)); x13 = bit32.bxor(x13, bit32.rrotate(x12 + x15, 23))
	x14 = bit32.bxor(x14, bit32.rrotate(x13 + x12, 19)); x15 = bit32.bxor(x15, bit32.rrotate(x14 + x13, 14))
	p1 = bit32.band(p1 + x0, 0xFFFFFFFF); p2 = bit32.band(p2 + x5, 0xFFFFFFFF); p3 = bit32.band(p3 + x10, 0xFFFFFFFF); p4 = bit32.band(p4 + x15, 0xFFFFFFFF)
	p5 = bit32.band(p5 + x4, 0xFFFFFFFF); p6 = bit32.band(p6 + x9, 0xFFFFFFFF); p7 = bit32.band(p7 + x14, 0xFFFFFFFF); p8 = bit32.band(p8 + x3, 0xFFFFFFFF)
	p9 = bit32.band(p9 + x8, 0xFFFFFFFF); p10 = bit32.band(p10 + x13, 0xFFFFFFFF); p11 = bit32.band(p11 + x2, 0xFFFFFFFF); p12 = bit32.band(p12 + x7, 0xFFFFFFFF)
	p13 = bit32.band(p13 + x12, 0xFFFFFFFF); p14 = bit32.band(p14 + x1, 0xFFFFFFFF); p15 = bit32.band(p15 + x6, 0xFFFFFFFF); p16 = bit32.band(p16 + x11, 0xFFFFFFFF)
	buffer.writeu32(X, 960, p1); buffer.writeu32(X, 960 + 4, p2); buffer.writeu32(X, 960 + 8, p3); buffer.writeu32(X, 960 + 12, p4)
	buffer.writeu32(X, 960 + 16, p5); buffer.writeu32(X, 960 + 20, p6); buffer.writeu32(X, 960 + 24, p7); buffer.writeu32(X, 960 + 28, p8)
	buffer.writeu32(X, 960 + 32, p9); buffer.writeu32(X, 960 + 36, p10); buffer.writeu32(X, 960 + 40, p11); buffer.writeu32(X, 960 + 44, p12)
	buffer.writeu32(X, 960 + 48, p13); buffer.writeu32(X, 960 + 52, p14); buffer.writeu32(X, 960 + 56, p15); buffer.writeu32(X, 960 + 60, p16)
	return S0, S1, S2, wByte
end

local function runPhase4SliceLoop(
	V: buffer, X: buffer, S0: buffer, S1: buffer, S2: buffer,
	ypStep: number, stepEnd: number, wByte: number
): (buffer, buffer, buffer, number)
	local p1 = buffer.readu32(X, 960); local p2 = buffer.readu32(X, 960 + 4); local p3 = buffer.readu32(X, 960 + 8); local p4 = buffer.readu32(X, 960 + 12)
	local p5 = buffer.readu32(X, 960 + 16); local p6 = buffer.readu32(X, 960 + 20); local p7 = buffer.readu32(X, 960 + 24); local p8 = buffer.readu32(X, 960 + 28)
	local p9 = buffer.readu32(X, 960 + 32); local p10 = buffer.readu32(X, 960 + 36); local p11 = buffer.readu32(X, 960 + 40); local p12 = buffer.readu32(X, 960 + 44)
	local p13 = buffer.readu32(X, 960 + 48); local p14 = buffer.readu32(X, 960 + 52); local p15 = buffer.readu32(X, 960 + 56); local p16 = buffer.readu32(X, 960 + 60)
	local normalEnd = math.min(stepEnd, 682)
	for _ = ypStep, normalEnd do
		local jbase = bit32.band(p1, 2047) * 1024
		p1 = bit32.bxor(p1, buffer.readu32(V, jbase + 960)); p2 = bit32.bxor(p2, buffer.readu32(V, jbase + 960 + 4))
		p3 = bit32.bxor(p3, buffer.readu32(V, jbase + 960 + 8)); p4 = bit32.bxor(p4, buffer.readu32(V, jbase + 960 + 12))
		p5 = bit32.bxor(p5, buffer.readu32(V, jbase + 960 + 16)); p6 = bit32.bxor(p6, buffer.readu32(V, jbase + 960 + 20))
		p7 = bit32.bxor(p7, buffer.readu32(V, jbase + 960 + 24)); p8 = bit32.bxor(p8, buffer.readu32(V, jbase + 960 + 28))
		p9 = bit32.bxor(p9, buffer.readu32(V, jbase + 960 + 32)); p10 = bit32.bxor(p10, buffer.readu32(V, jbase + 960 + 36))
		p11 = bit32.bxor(p11, buffer.readu32(V, jbase + 960 + 40)); p12 = bit32.bxor(p12, buffer.readu32(V, jbase + 960 + 44))
		p13 = bit32.bxor(p13, buffer.readu32(V, jbase + 960 + 48)); p14 = bit32.bxor(p14, buffer.readu32(V, jbase + 960 + 52))
		p15 = bit32.bxor(p15, buffer.readu32(V, jbase + 960 + 56)); p16 = bit32.bxor(p16, buffer.readu32(V, jbase + 960 + 60))

		for blk = 0, 15 do
			local bo = blk * 64
			local vo = jbase + bo
			local y: number
			y = bit32.bxor(buffer.readu32(X, bo), buffer.readu32(V, vo)); buffer.writeu32(V, vo, y); p1 = bit32.bxor(p1, y)
			y = bit32.bxor(buffer.readu32(X, bo + 4), buffer.readu32(V, vo + 4)); buffer.writeu32(V, vo + 4, y); p2 = bit32.bxor(p2, y)
			y = bit32.bxor(buffer.readu32(X, bo + 8), buffer.readu32(V, vo + 8)); buffer.writeu32(V, vo + 8, y); p3 = bit32.bxor(p3, y)
			y = bit32.bxor(buffer.readu32(X, bo + 12), buffer.readu32(V, vo + 12)); buffer.writeu32(V, vo + 12, y); p4 = bit32.bxor(p4, y)
			y = bit32.bxor(buffer.readu32(X, bo + 16), buffer.readu32(V, vo + 16)); buffer.writeu32(V, vo + 16, y); p5 = bit32.bxor(p5, y)
			y = bit32.bxor(buffer.readu32(X, bo + 20), buffer.readu32(V, vo + 20)); buffer.writeu32(V, vo + 20, y); p6 = bit32.bxor(p6, y)
			y = bit32.bxor(buffer.readu32(X, bo + 24), buffer.readu32(V, vo + 24)); buffer.writeu32(V, vo + 24, y); p7 = bit32.bxor(p7, y)
			y = bit32.bxor(buffer.readu32(X, bo + 28), buffer.readu32(V, vo + 28)); buffer.writeu32(V, vo + 28, y); p8 = bit32.bxor(p8, y)
			y = bit32.bxor(buffer.readu32(X, bo + 32), buffer.readu32(V, vo + 32)); buffer.writeu32(V, vo + 32, y); p9 = bit32.bxor(p9, y)
			y = bit32.bxor(buffer.readu32(X, bo + 36), buffer.readu32(V, vo + 36)); buffer.writeu32(V, vo + 36, y); p10 = bit32.bxor(p10, y)
			y = bit32.bxor(buffer.readu32(X, bo + 40), buffer.readu32(V, vo + 40)); buffer.writeu32(V, vo + 40, y); p11 = bit32.bxor(p11, y)
			y = bit32.bxor(buffer.readu32(X, bo + 44), buffer.readu32(V, vo + 44)); buffer.writeu32(V, vo + 44, y); p12 = bit32.bxor(p12, y)
			y = bit32.bxor(buffer.readu32(X, bo + 48), buffer.readu32(V, vo + 48)); buffer.writeu32(V, vo + 48, y); p13 = bit32.bxor(p13, y)
			y = bit32.bxor(buffer.readu32(X, bo + 52), buffer.readu32(V, vo + 52)); buffer.writeu32(V, vo + 52, y); p14 = bit32.bxor(p14, y)
			y = bit32.bxor(buffer.readu32(X, bo + 56), buffer.readu32(V, vo + 56)); buffer.writeu32(V, vo + 56, y); p15 = bit32.bxor(p15, y)
			y = bit32.bxor(buffer.readu32(X, bo + 60), buffer.readu32(V, vo + 60)); buffer.writeu32(V, vo + 60, y); p16 = bit32.bxor(p16, y)

			local s0b, s1b, xh0, q0, q1s, mhi, t, ts, c
			-- Round 0
			s0b = bit32.band(p1, 0x7FF0); s1b = bit32.band(p2, 0x7FF0)
			xh0 = bit32.band(p2, 0xFFFF)
			q0 = p1 * xh0; q1s = (p1 * INV_2E32) * (p2 - xh0); mhi = math.floor(q1s)
			t = (q0 + buffer.readu32(S0, s0b)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = math.floor(ts)
			p1 = bit32.bxor((ts - c) * TWO_32, buffer.readu32(S1, s1b))
			p2 = bit32.bxor(mhi + c + buffer.readu32(S0, s0b + 4), buffer.readu32(S1, s1b + 4))
			xh0 = bit32.band(p4, 0xFFFF)
			q0 = p3 * xh0; q1s = (p3 * INV_2E32) * (p4 - xh0); mhi = math.floor(q1s)
			t = (q0 + buffer.readu32(S0, s0b + 8)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = math.floor(ts)
			p3 = bit32.bxor((ts - c) * TWO_32, buffer.readu32(S1, s1b + 8))
			p4 = bit32.bxor(mhi + c + buffer.readu32(S0, s0b + 12), buffer.readu32(S1, s1b + 12))
			buffer.writeu32(S0, wByte, p1); buffer.writeu32(S0, wByte + 4, p2); buffer.writeu32(S0, wByte + 8, p3); buffer.writeu32(S0, wByte + 12, p4)
			s0b = bit32.band(p5, 0x7FF0); s1b = bit32.band(p6, 0x7FF0)
			xh0 = bit32.band(p6, 0xFFFF)
			q0 = p5 * xh0; q1s = (p5 * INV_2E32) * (p6 - xh0); mhi = math.floor(q1s)
			t = (q0 + buffer.readu32(S0, s0b)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = math.floor(ts)
			p5 = bit32.bxor((ts - c) * TWO_32, buffer.readu32(S1, s1b))
			p6 = bit32.bxor(mhi + c + buffer.readu32(S0, s0b + 4), buffer.readu32(S1, s1b + 4))
			xh0 = bit32.band(p8, 0xFFFF)
			q0 = p7 * xh0; q1s = (p7 * INV_2E32) * (p8 - xh0); mhi = math.floor(q1s)
			t = (q0 + buffer.readu32(S0, s0b + 8)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = math.floor(ts)
			p7 = bit32.bxor((ts - c) * TWO_32, buffer.readu32(S1, s1b + 8))
			p8 = bit32.bxor(mhi + c + buffer.readu32(S0, s0b + 12), buffer.readu32(S1, s1b + 12))
			buffer.writeu32(S1, wByte, p5); buffer.writeu32(S1, wByte + 4, p6); buffer.writeu32(S1, wByte + 8, p7); buffer.writeu32(S1, wByte + 12, p8)
			s0b = bit32.band(p9, 0x7FF0); s1b = bit32.band(p10, 0x7FF0)
			xh0 = bit32.band(p10, 0xFFFF)
			q0 = p9 * xh0; q1s = (p9 * INV_2E32) * (p10 - xh0); mhi = math.floor(q1s)
			t = (q0 + buffer.readu32(S0, s0b)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = math.floor(ts)
			p9 = bit32.bxor((ts - c) * TWO_32, buffer.readu32(S1, s1b))
			p10 = bit32.bxor(mhi + c + buffer.readu32(S0, s0b + 4), buffer.readu32(S1, s1b + 4))
			xh0 = bit32.band(p12, 0xFFFF)
			q0 = p11 * xh0; q1s = (p11 * INV_2E32) * (p12 - xh0); mhi = math.floor(q1s)
			t = (q0 + buffer.readu32(S0, s0b + 8)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = math.floor(ts)
			p11 = bit32.bxor((ts - c) * TWO_32, buffer.readu32(S1, s1b + 8))
			p12 = bit32.bxor(mhi + c + buffer.readu32(S0, s0b + 12), buffer.readu32(S1, s1b + 12))
			buffer.writeu32(S0, wByte + 16, p9); buffer.writeu32(S0, wByte + 16 + 4, p10); buffer.writeu32(S0, wByte + 16 + 8, p11); buffer.writeu32(S0, wByte + 16 + 12, p12)
			s0b = bit32.band(p13, 0x7FF0); s1b = bit32.band(p14, 0x7FF0)
			xh0 = bit32.band(p14, 0xFFFF)
			q0 = p13 * xh0; q1s = (p13 * INV_2E32) * (p14 - xh0); mhi = math.floor(q1s)
			t = (q0 + buffer.readu32(S0, s0b)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = math.floor(ts)
			p13 = bit32.bxor((ts - c) * TWO_32, buffer.readu32(S1, s1b))
			p14 = bit32.bxor(mhi + c + buffer.readu32(S0, s0b + 4), buffer.readu32(S1, s1b + 4))
			xh0 = bit32.band(p16, 0xFFFF)
			q0 = p15 * xh0; q1s = (p15 * INV_2E32) * (p16 - xh0); mhi = math.floor(q1s)
			t = (q0 + buffer.readu32(S0, s0b + 8)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = math.floor(ts)
			p15 = bit32.bxor((ts - c) * TWO_32, buffer.readu32(S1, s1b + 8))
			p16 = bit32.bxor(mhi + c + buffer.readu32(S0, s0b + 12), buffer.readu32(S1, s1b + 12))
			buffer.writeu32(S1, wByte + 16, p13); buffer.writeu32(S1, wByte + 16 + 4, p14); buffer.writeu32(S1, wByte + 16 + 8, p15); buffer.writeu32(S1, wByte + 16 + 12, p16)
			local wR = wByte + 32
			for _ = 1, 2 do
				s0b = bit32.band(p1, 0x7FF0); s1b = bit32.band(p2, 0x7FF0)
				xh0 = bit32.band(p2, 0xFFFF)
				q0 = p1 * xh0; q1s = (p1 * INV_2E32) * (p2 - xh0); mhi = math.floor(q1s)
				t = (q0 + buffer.readu32(S0, s0b)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = math.floor(ts)
				p1 = bit32.bxor((ts - c) * TWO_32, buffer.readu32(S1, s1b))
				p2 = bit32.bxor(mhi + c + buffer.readu32(S0, s0b + 4), buffer.readu32(S1, s1b + 4))
				xh0 = bit32.band(p4, 0xFFFF)
				q0 = p3 * xh0; q1s = (p3 * INV_2E32) * (p4 - xh0); mhi = math.floor(q1s)
				t = (q0 + buffer.readu32(S0, s0b + 8)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = math.floor(ts)
				p3 = bit32.bxor((ts - c) * TWO_32, buffer.readu32(S1, s1b + 8))
				p4 = bit32.bxor(mhi + c + buffer.readu32(S0, s0b + 12), buffer.readu32(S1, s1b + 12))
				buffer.writeu32(S0, wR, p1); buffer.writeu32(S0, wR + 4, p2); buffer.writeu32(S0, wR + 8, p3); buffer.writeu32(S0, wR + 12, p4)
				s0b = bit32.band(p5, 0x7FF0); s1b = bit32.band(p6, 0x7FF0)
				xh0 = bit32.band(p6, 0xFFFF)
				q0 = p5 * xh0; q1s = (p5 * INV_2E32) * (p6 - xh0); mhi = math.floor(q1s)
				t = (q0 + buffer.readu32(S0, s0b)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = math.floor(ts)
				p5 = bit32.bxor((ts - c) * TWO_32, buffer.readu32(S1, s1b))
				p6 = bit32.bxor(mhi + c + buffer.readu32(S0, s0b + 4), buffer.readu32(S1, s1b + 4))
				xh0 = bit32.band(p8, 0xFFFF)
				q0 = p7 * xh0; q1s = (p7 * INV_2E32) * (p8 - xh0); mhi = math.floor(q1s)
				t = (q0 + buffer.readu32(S0, s0b + 8)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = math.floor(ts)
				p7 = bit32.bxor((ts - c) * TWO_32, buffer.readu32(S1, s1b + 8))
				p8 = bit32.bxor(mhi + c + buffer.readu32(S0, s0b + 12), buffer.readu32(S1, s1b + 12))
				buffer.writeu32(S1, wR, p5); buffer.writeu32(S1, wR + 4, p6); buffer.writeu32(S1, wR + 8, p7); buffer.writeu32(S1, wR + 12, p8)
				s0b = bit32.band(p9, 0x7FF0); s1b = bit32.band(p10, 0x7FF0)
				xh0 = bit32.band(p10, 0xFFFF)
				q0 = p9 * xh0; q1s = (p9 * INV_2E32) * (p10 - xh0); mhi = math.floor(q1s)
				t = (q0 + buffer.readu32(S0, s0b)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = math.floor(ts)
				p9 = bit32.bxor((ts - c) * TWO_32, buffer.readu32(S1, s1b))
				p10 = bit32.bxor(mhi + c + buffer.readu32(S0, s0b + 4), buffer.readu32(S1, s1b + 4))
				xh0 = bit32.band(p12, 0xFFFF)
				q0 = p11 * xh0; q1s = (p11 * INV_2E32) * (p12 - xh0); mhi = math.floor(q1s)
				t = (q0 + buffer.readu32(S0, s0b + 8)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = math.floor(ts)
				p11 = bit32.bxor((ts - c) * TWO_32, buffer.readu32(S1, s1b + 8))
				p12 = bit32.bxor(mhi + c + buffer.readu32(S0, s0b + 12), buffer.readu32(S1, s1b + 12))
				s0b = bit32.band(p13, 0x7FF0); s1b = bit32.band(p14, 0x7FF0)
				xh0 = bit32.band(p14, 0xFFFF)
				q0 = p13 * xh0; q1s = (p13 * INV_2E32) * (p14 - xh0); mhi = math.floor(q1s)
				t = (q0 + buffer.readu32(S0, s0b)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = math.floor(ts)
				p13 = bit32.bxor((ts - c) * TWO_32, buffer.readu32(S1, s1b))
				p14 = bit32.bxor(mhi + c + buffer.readu32(S0, s0b + 4), buffer.readu32(S1, s1b + 4))
				xh0 = bit32.band(p16, 0xFFFF)
				q0 = p15 * xh0; q1s = (p15 * INV_2E32) * (p16 - xh0); mhi = math.floor(q1s)
				t = (q0 + buffer.readu32(S0, s0b + 8)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = math.floor(ts)
				p15 = bit32.bxor((ts - c) * TWO_32, buffer.readu32(S1, s1b + 8))
				p16 = bit32.bxor(mhi + c + buffer.readu32(S0, s0b + 12), buffer.readu32(S1, s1b + 12))
				wR = wR + 16
			end
			S0, S1, S2 = S2, S0, S1
			wByte = bit32.band(wByte + 64, 32767)
			if blk < 15 then
				buffer.writeu32(X, bo, p1); buffer.writeu32(X, bo + 4, p2); buffer.writeu32(X, bo + 8, p3); buffer.writeu32(X, bo + 12, p4)
				buffer.writeu32(X, bo + 16, p5); buffer.writeu32(X, bo + 20, p6); buffer.writeu32(X, bo + 24, p7); buffer.writeu32(X, bo + 28, p8)
				buffer.writeu32(X, bo + 32, p9); buffer.writeu32(X, bo + 36, p10); buffer.writeu32(X, bo + 40, p11); buffer.writeu32(X, bo + 44, p12)
				buffer.writeu32(X, bo + 48, p13); buffer.writeu32(X, bo + 52, p14); buffer.writeu32(X, bo + 56, p15); buffer.writeu32(X, bo + 60, p16)
			end
		end

		local x0, x1, x2, x3   = p1,  p14, p11, p8
		local x4, x5, x6, x7   = p5,  p2,  p15, p12
		local x8, x9, x10, x11 = p9,  p6,  p3,  p16
		local x12, x13, x14, x15 = p13, p10,  p7,  p4
		x4  = bit32.bxor(x4,  bit32.rrotate(x0  + x12, 25)); x8  = bit32.bxor(x8,  bit32.rrotate(x4  + x0,  23))
		x12 = bit32.bxor(x12, bit32.rrotate(x8  + x4,  19)); x0  = bit32.bxor(x0,  bit32.rrotate(x12 + x8,  14))
		x9  = bit32.bxor(x9,  bit32.rrotate(x5  + x1,  25)); x13 = bit32.bxor(x13, bit32.rrotate(x9  + x5,  23))
		x1  = bit32.bxor(x1,  bit32.rrotate(x13 + x9,  19)); x5  = bit32.bxor(x5,  bit32.rrotate(x1  + x13, 14))
		x14 = bit32.bxor(x14, bit32.rrotate(x10 + x6,  25)); x2  = bit32.bxor(x2,  bit32.rrotate(x14 + x10, 23))
		x6  = bit32.bxor(x6,  bit32.rrotate(x2  + x14, 19)); x10 = bit32.bxor(x10, bit32.rrotate(x6  + x2,  14))
		x3  = bit32.bxor(x3,  bit32.rrotate(x15 + x11, 25)); x7  = bit32.bxor(x7,  bit32.rrotate(x3  + x15, 23))
		x11 = bit32.bxor(x11, bit32.rrotate(x7  + x3,  19)); x15 = bit32.bxor(x15, bit32.rrotate(x11 + x7,  14))
		x1  = bit32.bxor(x1,  bit32.rrotate(x0  + x3,  25)); x2  = bit32.bxor(x2,  bit32.rrotate(x1  + x0,  23))
		x3  = bit32.bxor(x3,  bit32.rrotate(x2  + x1,  19)); x0  = bit32.bxor(x0,  bit32.rrotate(x3  + x2,  14))
		x6  = bit32.bxor(x6,  bit32.rrotate(x5  + x4,  25)); x7  = bit32.bxor(x7,  bit32.rrotate(x6  + x5,  23))
		x4  = bit32.bxor(x4,  bit32.rrotate(x7  + x6,  19)); x5  = bit32.bxor(x5,  bit32.rrotate(x4  + x7,  14))
		x11 = bit32.bxor(x11, bit32.rrotate(x10 + x9,  25)); x8  = bit32.bxor(x8,  bit32.rrotate(x11 + x10, 23))
		x9  = bit32.bxor(x9,  bit32.rrotate(x8  + x11, 19)); x10 = bit32.bxor(x10, bit32.rrotate(x9  + x8,  14))
		x12 = bit32.bxor(x12, bit32.rrotate(x15 + x14, 25)); x13 = bit32.bxor(x13, bit32.rrotate(x12 + x15, 23))
		x14 = bit32.bxor(x14, bit32.rrotate(x13 + x12, 19)); x15 = bit32.bxor(x15, bit32.rrotate(x14 + x13, 14))
		p1 = bit32.band(p1 + x0, 0xFFFFFFFF); p2 = bit32.band(p2 + x5, 0xFFFFFFFF); p3 = bit32.band(p3 + x10, 0xFFFFFFFF); p4 = bit32.band(p4 + x15, 0xFFFFFFFF)
		p5 = bit32.band(p5 + x4, 0xFFFFFFFF); p6 = bit32.band(p6 + x9, 0xFFFFFFFF); p7 = bit32.band(p7 + x14, 0xFFFFFFFF); p8 = bit32.band(p8 + x3, 0xFFFFFFFF)
		p9 = bit32.band(p9 + x8, 0xFFFFFFFF); p10 = bit32.band(p10 + x13, 0xFFFFFFFF); p11 = bit32.band(p11 + x2, 0xFFFFFFFF); p12 = bit32.band(p12 + x7, 0xFFFFFFFF)
		p13 = bit32.band(p13 + x12, 0xFFFFFFFF); p14 = bit32.band(p14 + x1, 0xFFFFFFFF); p15 = bit32.band(p15 + x6, 0xFFFFFFFF); p16 = bit32.band(p16 + x11, 0xFFFFFFFF)
		buffer.writeu32(X, 960, p1); buffer.writeu32(X, 960 + 4, p2); buffer.writeu32(X, 960 + 8, p3); buffer.writeu32(X, 960 + 12, p4)
		buffer.writeu32(X, 960 + 16, p5); buffer.writeu32(X, 960 + 20, p6); buffer.writeu32(X, 960 + 24, p7); buffer.writeu32(X, 960 + 28, p8)
		buffer.writeu32(X, 960 + 32, p9); buffer.writeu32(X, 960 + 36, p10); buffer.writeu32(X, 960 + 40, p11); buffer.writeu32(X, 960 + 44, p12)
		buffer.writeu32(X, 960 + 48, p13); buffer.writeu32(X, 960 + 52, p14); buffer.writeu32(X, 960 + 56, p15); buffer.writeu32(X, 960 + 60, p16)
	end

	if stepEnd == 683 then
		return runPhase4Terminal683(V, X, S0, S1, S2, wByte)
	end
	return S0, S1, S2, wByte
end

local function runPhase4SliceUnroll(
	V: buffer, X: buffer, S0: buffer, S1: buffer, S2: buffer,
	ypStep: number, stepEnd: number, wByte: number
): (buffer, buffer, buffer, number)
	local p1 = buffer.readu32(X, 960); local p2 = buffer.readu32(X, 960 + 4); local p3 = buffer.readu32(X, 960 + 8); local p4 = buffer.readu32(X, 960 + 12)
	local p5 = buffer.readu32(X, 960 + 16); local p6 = buffer.readu32(X, 960 + 20); local p7 = buffer.readu32(X, 960 + 24); local p8 = buffer.readu32(X, 960 + 28)
	local p9 = buffer.readu32(X, 960 + 32); local p10 = buffer.readu32(X, 960 + 36); local p11 = buffer.readu32(X, 960 + 40); local p12 = buffer.readu32(X, 960 + 44)
	local p13 = buffer.readu32(X, 960 + 48); local p14 = buffer.readu32(X, 960 + 52); local p15 = buffer.readu32(X, 960 + 56); local p16 = buffer.readu32(X, 960 + 60)
	local normalEnd = math.min(stepEnd, 682)
	for _ = ypStep, normalEnd do
		local jbase = bit32.band(p1, 2047) * 1024
		p1 = bit32.bxor(p1, buffer.readu32(V, jbase + 960)); p2 = bit32.bxor(p2, buffer.readu32(V, jbase + 960 + 4))
		p3 = bit32.bxor(p3, buffer.readu32(V, jbase + 960 + 8)); p4 = bit32.bxor(p4, buffer.readu32(V, jbase + 960 + 12))
		p5 = bit32.bxor(p5, buffer.readu32(V, jbase + 960 + 16)); p6 = bit32.bxor(p6, buffer.readu32(V, jbase + 960 + 20))
		p7 = bit32.bxor(p7, buffer.readu32(V, jbase + 960 + 24)); p8 = bit32.bxor(p8, buffer.readu32(V, jbase + 960 + 28))
		p9 = bit32.bxor(p9, buffer.readu32(V, jbase + 960 + 32)); p10 = bit32.bxor(p10, buffer.readu32(V, jbase + 960 + 36))
		p11 = bit32.bxor(p11, buffer.readu32(V, jbase + 960 + 40)); p12 = bit32.bxor(p12, buffer.readu32(V, jbase + 960 + 44))
		p13 = bit32.bxor(p13, buffer.readu32(V, jbase + 960 + 48)); p14 = bit32.bxor(p14, buffer.readu32(V, jbase + 960 + 52))
		p15 = bit32.bxor(p15, buffer.readu32(V, jbase + 960 + 56)); p16 = bit32.bxor(p16, buffer.readu32(V, jbase + 960 + 60))

		for blk = 0, 15 do
			local bo = blk * 64
			local vo = jbase + bo
			local y: number
			y = bit32.bxor(buffer.readu32(X, bo), buffer.readu32(V, vo)); buffer.writeu32(V, vo, y); p1 = bit32.bxor(p1, y)
			y = bit32.bxor(buffer.readu32(X, bo + 4), buffer.readu32(V, vo + 4)); buffer.writeu32(V, vo + 4, y); p2 = bit32.bxor(p2, y)
			y = bit32.bxor(buffer.readu32(X, bo + 8), buffer.readu32(V, vo + 8)); buffer.writeu32(V, vo + 8, y); p3 = bit32.bxor(p3, y)
			y = bit32.bxor(buffer.readu32(X, bo + 12), buffer.readu32(V, vo + 12)); buffer.writeu32(V, vo + 12, y); p4 = bit32.bxor(p4, y)
			y = bit32.bxor(buffer.readu32(X, bo + 16), buffer.readu32(V, vo + 16)); buffer.writeu32(V, vo + 16, y); p5 = bit32.bxor(p5, y)
			y = bit32.bxor(buffer.readu32(X, bo + 20), buffer.readu32(V, vo + 20)); buffer.writeu32(V, vo + 20, y); p6 = bit32.bxor(p6, y)
			y = bit32.bxor(buffer.readu32(X, bo + 24), buffer.readu32(V, vo + 24)); buffer.writeu32(V, vo + 24, y); p7 = bit32.bxor(p7, y)
			y = bit32.bxor(buffer.readu32(X, bo + 28), buffer.readu32(V, vo + 28)); buffer.writeu32(V, vo + 28, y); p8 = bit32.bxor(p8, y)
			y = bit32.bxor(buffer.readu32(X, bo + 32), buffer.readu32(V, vo + 32)); buffer.writeu32(V, vo + 32, y); p9 = bit32.bxor(p9, y)
			y = bit32.bxor(buffer.readu32(X, bo + 36), buffer.readu32(V, vo + 36)); buffer.writeu32(V, vo + 36, y); p10 = bit32.bxor(p10, y)
			y = bit32.bxor(buffer.readu32(X, bo + 40), buffer.readu32(V, vo + 40)); buffer.writeu32(V, vo + 40, y); p11 = bit32.bxor(p11, y)
			y = bit32.bxor(buffer.readu32(X, bo + 44), buffer.readu32(V, vo + 44)); buffer.writeu32(V, vo + 44, y); p12 = bit32.bxor(p12, y)
			y = bit32.bxor(buffer.readu32(X, bo + 48), buffer.readu32(V, vo + 48)); buffer.writeu32(V, vo + 48, y); p13 = bit32.bxor(p13, y)
			y = bit32.bxor(buffer.readu32(X, bo + 52), buffer.readu32(V, vo + 52)); buffer.writeu32(V, vo + 52, y); p14 = bit32.bxor(p14, y)
			y = bit32.bxor(buffer.readu32(X, bo + 56), buffer.readu32(V, vo + 56)); buffer.writeu32(V, vo + 56, y); p15 = bit32.bxor(p15, y)
			y = bit32.bxor(buffer.readu32(X, bo + 60), buffer.readu32(V, vo + 60)); buffer.writeu32(V, vo + 60, y); p16 = bit32.bxor(p16, y)

			local s0b, s1b, xh0, q0, q1s, mhi, t, ts, c
			-- Round 0
			s0b = bit32.band(p1, 0x7FF0); s1b = bit32.band(p2, 0x7FF0)
			xh0 = bit32.band(p2, 0xFFFF)
			q0 = p1 * xh0; q1s = (p1 * INV_2E32) * (p2 - xh0); mhi = math.floor(q1s)
			t = (q0 + buffer.readu32(S0, s0b)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = math.floor(ts)
			p1 = bit32.bxor((ts - c) * TWO_32, buffer.readu32(S1, s1b))
			p2 = bit32.bxor(mhi + c + buffer.readu32(S0, s0b + 4), buffer.readu32(S1, s1b + 4))
			xh0 = bit32.band(p4, 0xFFFF)
			q0 = p3 * xh0; q1s = (p3 * INV_2E32) * (p4 - xh0); mhi = math.floor(q1s)
			t = (q0 + buffer.readu32(S0, s0b + 8)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = math.floor(ts)
			p3 = bit32.bxor((ts - c) * TWO_32, buffer.readu32(S1, s1b + 8))
			p4 = bit32.bxor(mhi + c + buffer.readu32(S0, s0b + 12), buffer.readu32(S1, s1b + 12))
			buffer.writeu32(S0, wByte, p1); buffer.writeu32(S0, wByte + 4, p2); buffer.writeu32(S0, wByte + 8, p3); buffer.writeu32(S0, wByte + 12, p4)
			s0b = bit32.band(p5, 0x7FF0); s1b = bit32.band(p6, 0x7FF0)
			xh0 = bit32.band(p6, 0xFFFF)
			q0 = p5 * xh0; q1s = (p5 * INV_2E32) * (p6 - xh0); mhi = math.floor(q1s)
			t = (q0 + buffer.readu32(S0, s0b)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = math.floor(ts)
			p5 = bit32.bxor((ts - c) * TWO_32, buffer.readu32(S1, s1b))
			p6 = bit32.bxor(mhi + c + buffer.readu32(S0, s0b + 4), buffer.readu32(S1, s1b + 4))
			xh0 = bit32.band(p8, 0xFFFF)
			q0 = p7 * xh0; q1s = (p7 * INV_2E32) * (p8 - xh0); mhi = math.floor(q1s)
			t = (q0 + buffer.readu32(S0, s0b + 8)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = math.floor(ts)
			p7 = bit32.bxor((ts - c) * TWO_32, buffer.readu32(S1, s1b + 8))
			p8 = bit32.bxor(mhi + c + buffer.readu32(S0, s0b + 12), buffer.readu32(S1, s1b + 12))
			buffer.writeu32(S1, wByte, p5); buffer.writeu32(S1, wByte + 4, p6); buffer.writeu32(S1, wByte + 8, p7); buffer.writeu32(S1, wByte + 12, p8)
			s0b = bit32.band(p9, 0x7FF0); s1b = bit32.band(p10, 0x7FF0)
			xh0 = bit32.band(p10, 0xFFFF)
			q0 = p9 * xh0; q1s = (p9 * INV_2E32) * (p10 - xh0); mhi = math.floor(q1s)
			t = (q0 + buffer.readu32(S0, s0b)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = math.floor(ts)
			p9 = bit32.bxor((ts - c) * TWO_32, buffer.readu32(S1, s1b))
			p10 = bit32.bxor(mhi + c + buffer.readu32(S0, s0b + 4), buffer.readu32(S1, s1b + 4))
			xh0 = bit32.band(p12, 0xFFFF)
			q0 = p11 * xh0; q1s = (p11 * INV_2E32) * (p12 - xh0); mhi = math.floor(q1s)
			t = (q0 + buffer.readu32(S0, s0b + 8)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = math.floor(ts)
			p11 = bit32.bxor((ts - c) * TWO_32, buffer.readu32(S1, s1b + 8))
			p12 = bit32.bxor(mhi + c + buffer.readu32(S0, s0b + 12), buffer.readu32(S1, s1b + 12))
			buffer.writeu32(S0, wByte + 16, p9); buffer.writeu32(S0, wByte + 16 + 4, p10); buffer.writeu32(S0, wByte + 16 + 8, p11); buffer.writeu32(S0, wByte + 16 + 12, p12)
			s0b = bit32.band(p13, 0x7FF0); s1b = bit32.band(p14, 0x7FF0)
			xh0 = bit32.band(p14, 0xFFFF)
			q0 = p13 * xh0; q1s = (p13 * INV_2E32) * (p14 - xh0); mhi = math.floor(q1s)
			t = (q0 + buffer.readu32(S0, s0b)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = math.floor(ts)
			p13 = bit32.bxor((ts - c) * TWO_32, buffer.readu32(S1, s1b))
			p14 = bit32.bxor(mhi + c + buffer.readu32(S0, s0b + 4), buffer.readu32(S1, s1b + 4))
			xh0 = bit32.band(p16, 0xFFFF)
			q0 = p15 * xh0; q1s = (p15 * INV_2E32) * (p16 - xh0); mhi = math.floor(q1s)
			t = (q0 + buffer.readu32(S0, s0b + 8)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = math.floor(ts)
			p15 = bit32.bxor((ts - c) * TWO_32, buffer.readu32(S1, s1b + 8))
			p16 = bit32.bxor(mhi + c + buffer.readu32(S0, s0b + 12), buffer.readu32(S1, s1b + 12))
			buffer.writeu32(S1, wByte + 16, p13); buffer.writeu32(S1, wByte + 16 + 4, p14); buffer.writeu32(S1, wByte + 16 + 8, p15); buffer.writeu32(S1, wByte + 16 + 12, p16)
			-- Round 1
			s0b = bit32.band(p1, 0x7FF0); s1b = bit32.band(p2, 0x7FF0)
			xh0 = bit32.band(p2, 0xFFFF)
			q0 = p1 * xh0; q1s = (p1 * INV_2E32) * (p2 - xh0); mhi = math.floor(q1s)
			t = (q0 + buffer.readu32(S0, s0b)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = math.floor(ts)
			p1 = bit32.bxor((ts - c) * TWO_32, buffer.readu32(S1, s1b))
			p2 = bit32.bxor(mhi + c + buffer.readu32(S0, s0b + 4), buffer.readu32(S1, s1b + 4))
			xh0 = bit32.band(p4, 0xFFFF)
			q0 = p3 * xh0; q1s = (p3 * INV_2E32) * (p4 - xh0); mhi = math.floor(q1s)
			t = (q0 + buffer.readu32(S0, s0b + 8)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = math.floor(ts)
			p3 = bit32.bxor((ts - c) * TWO_32, buffer.readu32(S1, s1b + 8))
			p4 = bit32.bxor(mhi + c + buffer.readu32(S0, s0b + 12), buffer.readu32(S1, s1b + 12))
			buffer.writeu32(S0, wByte + 32, p1); buffer.writeu32(S0, wByte + 32 + 4, p2); buffer.writeu32(S0, wByte + 32 + 8, p3); buffer.writeu32(S0, wByte + 32 + 12, p4)
			s0b = bit32.band(p5, 0x7FF0); s1b = bit32.band(p6, 0x7FF0)
			xh0 = bit32.band(p6, 0xFFFF)
			q0 = p5 * xh0; q1s = (p5 * INV_2E32) * (p6 - xh0); mhi = math.floor(q1s)
			t = (q0 + buffer.readu32(S0, s0b)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = math.floor(ts)
			p5 = bit32.bxor((ts - c) * TWO_32, buffer.readu32(S1, s1b))
			p6 = bit32.bxor(mhi + c + buffer.readu32(S0, s0b + 4), buffer.readu32(S1, s1b + 4))
			xh0 = bit32.band(p8, 0xFFFF)
			q0 = p7 * xh0; q1s = (p7 * INV_2E32) * (p8 - xh0); mhi = math.floor(q1s)
			t = (q0 + buffer.readu32(S0, s0b + 8)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = math.floor(ts)
			p7 = bit32.bxor((ts - c) * TWO_32, buffer.readu32(S1, s1b + 8))
			p8 = bit32.bxor(mhi + c + buffer.readu32(S0, s0b + 12), buffer.readu32(S1, s1b + 12))
			buffer.writeu32(S1, wByte + 32, p5); buffer.writeu32(S1, wByte + 32 + 4, p6); buffer.writeu32(S1, wByte + 32 + 8, p7); buffer.writeu32(S1, wByte + 32 + 12, p8)
			s0b = bit32.band(p9, 0x7FF0); s1b = bit32.band(p10, 0x7FF0)
			xh0 = bit32.band(p10, 0xFFFF)
			q0 = p9 * xh0; q1s = (p9 * INV_2E32) * (p10 - xh0); mhi = math.floor(q1s)
			t = (q0 + buffer.readu32(S0, s0b)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = math.floor(ts)
			p9 = bit32.bxor((ts - c) * TWO_32, buffer.readu32(S1, s1b))
			p10 = bit32.bxor(mhi + c + buffer.readu32(S0, s0b + 4), buffer.readu32(S1, s1b + 4))
			xh0 = bit32.band(p12, 0xFFFF)
			q0 = p11 * xh0; q1s = (p11 * INV_2E32) * (p12 - xh0); mhi = math.floor(q1s)
			t = (q0 + buffer.readu32(S0, s0b + 8)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = math.floor(ts)
			p11 = bit32.bxor((ts - c) * TWO_32, buffer.readu32(S1, s1b + 8))
			p12 = bit32.bxor(mhi + c + buffer.readu32(S0, s0b + 12), buffer.readu32(S1, s1b + 12))
			s0b = bit32.band(p13, 0x7FF0); s1b = bit32.band(p14, 0x7FF0)
			xh0 = bit32.band(p14, 0xFFFF)
			q0 = p13 * xh0; q1s = (p13 * INV_2E32) * (p14 - xh0); mhi = math.floor(q1s)
			t = (q0 + buffer.readu32(S0, s0b)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = math.floor(ts)
			p13 = bit32.bxor((ts - c) * TWO_32, buffer.readu32(S1, s1b))
			p14 = bit32.bxor(mhi + c + buffer.readu32(S0, s0b + 4), buffer.readu32(S1, s1b + 4))
			xh0 = bit32.band(p16, 0xFFFF)
			q0 = p15 * xh0; q1s = (p15 * INV_2E32) * (p16 - xh0); mhi = math.floor(q1s)
			t = (q0 + buffer.readu32(S0, s0b + 8)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = math.floor(ts)
			p15 = bit32.bxor((ts - c) * TWO_32, buffer.readu32(S1, s1b + 8))
			p16 = bit32.bxor(mhi + c + buffer.readu32(S0, s0b + 12), buffer.readu32(S1, s1b + 12))
			-- Round 2
			s0b = bit32.band(p1, 0x7FF0); s1b = bit32.band(p2, 0x7FF0)
			xh0 = bit32.band(p2, 0xFFFF)
			q0 = p1 * xh0; q1s = (p1 * INV_2E32) * (p2 - xh0); mhi = math.floor(q1s)
			t = (q0 + buffer.readu32(S0, s0b)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = math.floor(ts)
			p1 = bit32.bxor((ts - c) * TWO_32, buffer.readu32(S1, s1b))
			p2 = bit32.bxor(mhi + c + buffer.readu32(S0, s0b + 4), buffer.readu32(S1, s1b + 4))
			xh0 = bit32.band(p4, 0xFFFF)
			q0 = p3 * xh0; q1s = (p3 * INV_2E32) * (p4 - xh0); mhi = math.floor(q1s)
			t = (q0 + buffer.readu32(S0, s0b + 8)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = math.floor(ts)
			p3 = bit32.bxor((ts - c) * TWO_32, buffer.readu32(S1, s1b + 8))
			p4 = bit32.bxor(mhi + c + buffer.readu32(S0, s0b + 12), buffer.readu32(S1, s1b + 12))
			buffer.writeu32(S0, wByte + 48, p1); buffer.writeu32(S0, wByte + 48 + 4, p2); buffer.writeu32(S0, wByte + 48 + 8, p3); buffer.writeu32(S0, wByte + 48 + 12, p4)
			s0b = bit32.band(p5, 0x7FF0); s1b = bit32.band(p6, 0x7FF0)
			xh0 = bit32.band(p6, 0xFFFF)
			q0 = p5 * xh0; q1s = (p5 * INV_2E32) * (p6 - xh0); mhi = math.floor(q1s)
			t = (q0 + buffer.readu32(S0, s0b)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = math.floor(ts)
			p5 = bit32.bxor((ts - c) * TWO_32, buffer.readu32(S1, s1b))
			p6 = bit32.bxor(mhi + c + buffer.readu32(S0, s0b + 4), buffer.readu32(S1, s1b + 4))
			xh0 = bit32.band(p8, 0xFFFF)
			q0 = p7 * xh0; q1s = (p7 * INV_2E32) * (p8 - xh0); mhi = math.floor(q1s)
			t = (q0 + buffer.readu32(S0, s0b + 8)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = math.floor(ts)
			p7 = bit32.bxor((ts - c) * TWO_32, buffer.readu32(S1, s1b + 8))
			p8 = bit32.bxor(mhi + c + buffer.readu32(S0, s0b + 12), buffer.readu32(S1, s1b + 12))
			buffer.writeu32(S1, wByte + 48, p5); buffer.writeu32(S1, wByte + 48 + 4, p6); buffer.writeu32(S1, wByte + 48 + 8, p7); buffer.writeu32(S1, wByte + 48 + 12, p8)
			s0b = bit32.band(p9, 0x7FF0); s1b = bit32.band(p10, 0x7FF0)
			xh0 = bit32.band(p10, 0xFFFF)
			q0 = p9 * xh0; q1s = (p9 * INV_2E32) * (p10 - xh0); mhi = math.floor(q1s)
			t = (q0 + buffer.readu32(S0, s0b)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = math.floor(ts)
			p9 = bit32.bxor((ts - c) * TWO_32, buffer.readu32(S1, s1b))
			p10 = bit32.bxor(mhi + c + buffer.readu32(S0, s0b + 4), buffer.readu32(S1, s1b + 4))
			xh0 = bit32.band(p12, 0xFFFF)
			q0 = p11 * xh0; q1s = (p11 * INV_2E32) * (p12 - xh0); mhi = math.floor(q1s)
			t = (q0 + buffer.readu32(S0, s0b + 8)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = math.floor(ts)
			p11 = bit32.bxor((ts - c) * TWO_32, buffer.readu32(S1, s1b + 8))
			p12 = bit32.bxor(mhi + c + buffer.readu32(S0, s0b + 12), buffer.readu32(S1, s1b + 12))
			s0b = bit32.band(p13, 0x7FF0); s1b = bit32.band(p14, 0x7FF0)
			xh0 = bit32.band(p14, 0xFFFF)
			q0 = p13 * xh0; q1s = (p13 * INV_2E32) * (p14 - xh0); mhi = math.floor(q1s)
			t = (q0 + buffer.readu32(S0, s0b)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = math.floor(ts)
			p13 = bit32.bxor((ts - c) * TWO_32, buffer.readu32(S1, s1b))
			p14 = bit32.bxor(mhi + c + buffer.readu32(S0, s0b + 4), buffer.readu32(S1, s1b + 4))
			xh0 = bit32.band(p16, 0xFFFF)
			q0 = p15 * xh0; q1s = (p15 * INV_2E32) * (p16 - xh0); mhi = math.floor(q1s)
			t = (q0 + buffer.readu32(S0, s0b + 8)) + (q1s - mhi) * TWO_32; ts = t * INV_2E32; c = math.floor(ts)
			p15 = bit32.bxor((ts - c) * TWO_32, buffer.readu32(S1, s1b + 8))
			p16 = bit32.bxor(mhi + c + buffer.readu32(S0, s0b + 12), buffer.readu32(S1, s1b + 12))
			S0, S1, S2 = S2, S0, S1
			wByte = bit32.band(wByte + 64, 32767)
			if blk < 15 then
				buffer.writeu32(X, bo, p1); buffer.writeu32(X, bo + 4, p2); buffer.writeu32(X, bo + 8, p3); buffer.writeu32(X, bo + 12, p4)
				buffer.writeu32(X, bo + 16, p5); buffer.writeu32(X, bo + 20, p6); buffer.writeu32(X, bo + 24, p7); buffer.writeu32(X, bo + 28, p8)
				buffer.writeu32(X, bo + 32, p9); buffer.writeu32(X, bo + 36, p10); buffer.writeu32(X, bo + 40, p11); buffer.writeu32(X, bo + 44, p12)
				buffer.writeu32(X, bo + 48, p13); buffer.writeu32(X, bo + 52, p14); buffer.writeu32(X, bo + 56, p15); buffer.writeu32(X, bo + 60, p16)
			end
		end

		local x0, x1, x2, x3   = p1,  p14, p11, p8
		local x4, x5, x6, x7   = p5,  p2,  p15, p12
		local x8, x9, x10, x11 = p9,  p6,  p3,  p16
		local x12, x13, x14, x15 = p13, p10,  p7,  p4
		x4  = bit32.bxor(x4,  bit32.rrotate(x0  + x12, 25)); x8  = bit32.bxor(x8,  bit32.rrotate(x4  + x0,  23))
		x12 = bit32.bxor(x12, bit32.rrotate(x8  + x4,  19)); x0  = bit32.bxor(x0,  bit32.rrotate(x12 + x8,  14))
		x9  = bit32.bxor(x9,  bit32.rrotate(x5  + x1,  25)); x13 = bit32.bxor(x13, bit32.rrotate(x9  + x5,  23))
		x1  = bit32.bxor(x1,  bit32.rrotate(x13 + x9,  19)); x5  = bit32.bxor(x5,  bit32.rrotate(x1  + x13, 14))
		x14 = bit32.bxor(x14, bit32.rrotate(x10 + x6,  25)); x2  = bit32.bxor(x2,  bit32.rrotate(x14 + x10, 23))
		x6  = bit32.bxor(x6,  bit32.rrotate(x2  + x14, 19)); x10 = bit32.bxor(x10, bit32.rrotate(x6  + x2,  14))
		x3  = bit32.bxor(x3,  bit32.rrotate(x15 + x11, 25)); x7  = bit32.bxor(x7,  bit32.rrotate(x3  + x15, 23))
		x11 = bit32.bxor(x11, bit32.rrotate(x7  + x3,  19)); x15 = bit32.bxor(x15, bit32.rrotate(x11 + x7,  14))
		x1  = bit32.bxor(x1,  bit32.rrotate(x0  + x3,  25)); x2  = bit32.bxor(x2,  bit32.rrotate(x1  + x0,  23))
		x3  = bit32.bxor(x3,  bit32.rrotate(x2  + x1,  19)); x0  = bit32.bxor(x0,  bit32.rrotate(x3  + x2,  14))
		x6  = bit32.bxor(x6,  bit32.rrotate(x5  + x4,  25)); x7  = bit32.bxor(x7,  bit32.rrotate(x6  + x5,  23))
		x4  = bit32.bxor(x4,  bit32.rrotate(x7  + x6,  19)); x5  = bit32.bxor(x5,  bit32.rrotate(x4  + x7,  14))
		x11 = bit32.bxor(x11, bit32.rrotate(x10 + x9,  25)); x8  = bit32.bxor(x8,  bit32.rrotate(x11 + x10, 23))
		x9  = bit32.bxor(x9,  bit32.rrotate(x8  + x11, 19)); x10 = bit32.bxor(x10, bit32.rrotate(x9  + x8,  14))
		x12 = bit32.bxor(x12, bit32.rrotate(x15 + x14, 25)); x13 = bit32.bxor(x13, bit32.rrotate(x12 + x15, 23))
		x14 = bit32.bxor(x14, bit32.rrotate(x13 + x12, 19)); x15 = bit32.bxor(x15, bit32.rrotate(x14 + x13, 14))
		p1 = bit32.band(p1 + x0, 0xFFFFFFFF); p2 = bit32.band(p2 + x5, 0xFFFFFFFF); p3 = bit32.band(p3 + x10, 0xFFFFFFFF); p4 = bit32.band(p4 + x15, 0xFFFFFFFF)
		p5 = bit32.band(p5 + x4, 0xFFFFFFFF); p6 = bit32.band(p6 + x9, 0xFFFFFFFF); p7 = bit32.band(p7 + x14, 0xFFFFFFFF); p8 = bit32.band(p8 + x3, 0xFFFFFFFF)
		p9 = bit32.band(p9 + x8, 0xFFFFFFFF); p10 = bit32.band(p10 + x13, 0xFFFFFFFF); p11 = bit32.band(p11 + x2, 0xFFFFFFFF); p12 = bit32.band(p12 + x7, 0xFFFFFFFF)
		p13 = bit32.band(p13 + x12, 0xFFFFFFFF); p14 = bit32.band(p14 + x1, 0xFFFFFFFF); p15 = bit32.band(p15 + x6, 0xFFFFFFFF); p16 = bit32.band(p16 + x11, 0xFFFFFFFF)
		buffer.writeu32(X, 960, p1); buffer.writeu32(X, 960 + 4, p2); buffer.writeu32(X, 960 + 8, p3); buffer.writeu32(X, 960 + 12, p4)
		buffer.writeu32(X, 960 + 16, p5); buffer.writeu32(X, 960 + 20, p6); buffer.writeu32(X, 960 + 24, p7); buffer.writeu32(X, 960 + 28, p8)
		buffer.writeu32(X, 960 + 32, p9); buffer.writeu32(X, 960 + 36, p10); buffer.writeu32(X, 960 + 40, p11); buffer.writeu32(X, 960 + 44, p12)
		buffer.writeu32(X, 960 + 48, p13); buffer.writeu32(X, 960 + 52, p14); buffer.writeu32(X, 960 + 56, p15); buffer.writeu32(X, 960 + 60, p16)
	end

	if stepEnd == 683 then
		return runPhase4Terminal683(V, X, S0, S1, S2, wByte)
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
	local words = table.create(8, 0xFFFFFFFF)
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
		words[i] = bit32.bor(
			bit32.bor(tBytes[o], bit32.lshift(tBytes[o + 1], 8)),
			bit32.bor(bit32.lshift(tBytes[o + 2], 16), bit32.lshift(tBytes[o + 3], 24))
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
	return string.format("%08x%08x%08x%08x%08x%08x%08x%08x", H[1], H[2], H[3], H[4], H[5], H[6], H[7], H[8])
end

local function permuteB128ToX1(B: buffer, X1: buffer)
	for k = 0, 1 do
		local kb = k * 64
		buffer.writeu32(X1, kb,      buffer.readu32(B, kb));      buffer.writeu32(X1, kb + 4,  buffer.readu32(B, kb + 20))
		buffer.writeu32(X1, kb + 8,  buffer.readu32(B, kb + 40)); buffer.writeu32(X1, kb + 12, buffer.readu32(B, kb + 60))
		buffer.writeu32(X1, kb + 16, buffer.readu32(B, kb + 16)); buffer.writeu32(X1, kb + 20, buffer.readu32(B, kb + 36))
		buffer.writeu32(X1, kb + 24, buffer.readu32(B, kb + 56)); buffer.writeu32(X1, kb + 28, buffer.readu32(B, kb + 12))
		buffer.writeu32(X1, kb + 32, buffer.readu32(B, kb + 32)); buffer.writeu32(X1, kb + 36, buffer.readu32(B, kb + 52))
		buffer.writeu32(X1, kb + 40, buffer.readu32(B, kb + 8));  buffer.writeu32(X1, kb + 44, buffer.readu32(B, kb + 28))
		buffer.writeu32(X1, kb + 48, buffer.readu32(B, kb + 48)); buffer.writeu32(X1, kb + 52, buffer.readu32(B, kb + 4))
		buffer.writeu32(X1, kb + 56, buffer.readu32(B, kb + 24)); buffer.writeu32(X1, kb + 60, buffer.readu32(B, kb + 44))
	end
end

local function readBlock15KeyWords(X: buffer, WBuf: buffer)
	buffer.writeu32(WBuf, 0,  bit32.bxor(bswap32(buffer.readu32(X, 960)),  0x36363636))
	buffer.writeu32(WBuf, 4,  bit32.bxor(bswap32(buffer.readu32(X, 1012)), 0x36363636))
	buffer.writeu32(WBuf, 8,  bit32.bxor(bswap32(buffer.readu32(X, 1000)), 0x36363636))
	buffer.writeu32(WBuf, 12, bit32.bxor(bswap32(buffer.readu32(X, 988)),  0x36363636))
	buffer.writeu32(WBuf, 16, bit32.bxor(bswap32(buffer.readu32(X, 976)),  0x36363636))
	buffer.writeu32(WBuf, 20, bit32.bxor(bswap32(buffer.readu32(X, 964)),  0x36363636))
	buffer.writeu32(WBuf, 24, bit32.bxor(bswap32(buffer.readu32(X, 1016)), 0x36363636))
	buffer.writeu32(WBuf, 28, bit32.bxor(bswap32(buffer.readu32(X, 1004)), 0x36363636))
	buffer.writeu32(WBuf, 32, bit32.bxor(bswap32(buffer.readu32(X, 992)),  0x36363636))
	buffer.writeu32(WBuf, 36, bit32.bxor(bswap32(buffer.readu32(X, 980)),  0x36363636))
	buffer.writeu32(WBuf, 40, bit32.bxor(bswap32(buffer.readu32(X, 968)),  0x36363636))
	buffer.writeu32(WBuf, 44, bit32.bxor(bswap32(buffer.readu32(X, 1020)), 0x36363636))
	buffer.writeu32(WBuf, 48, bit32.bxor(bswap32(buffer.readu32(X, 1008)), 0x36363636))
	buffer.writeu32(WBuf, 52, bit32.bxor(bswap32(buffer.readu32(X, 996)),  0x36363636))
	buffer.writeu32(WBuf, 56, bit32.bxor(bswap32(buffer.readu32(X, 984)),  0x36363636))
	buffer.writeu32(WBuf, 60, bit32.bxor(bswap32(buffer.readu32(X, 972)),  0x36363636))
end

local function xorKey64IpadToOpad(WBuf: buffer)
	for bo = 0, 60, 4 do
		buffer.writeu32(WBuf, bo, bit32.bxor(buffer.readu32(WBuf, bo), 0x6a6a6a6a))
	end
end

-- ============================================================================
-- Shared Core State Factory (Zero-Copy Phase 3 + +64B Cache-Line Padding)
-- ============================================================================
export type WorkerBuffers = {
	ypV: buffer,
	ypS0: buffer,
	ypS1: buffer,
	ypS2: buffer,
	ypB: buffer,
	ypX: buffer,
	ypX1: buffer,
}

local function allocateWorkerBuffers(): WorkerBuffers
	return {
		ypV = buffer.create(2049 * 1024 + 64),
		ypS0 = buffer.create(32768 + 64),
		ypS1 = buffer.create(32768 + 64),
		ypS2 = buffer.create(32768 + 64),
		ypB = buffer.create(128 + 64),
		ypX = buffer.create(1024 + 64),
		ypX1 = buffer.create(128 + 64),
	}
end

local function createCoreState(preBuffers: WorkerBuffers?, recordLastDigest: boolean?)
	local bufs = preBuffers or allocateWorkerBuffers()
	local ypV  = bufs.ypV
	local ypS0 = bufs.ypS0
	local ypS1 = bufs.ypS1
	local ypS2 = bufs.ypS2
	local curS0, curS1, curS2 = ypS0, ypS1, ypS2
	local ypB  = bufs.ypB
	local ypX  = bufs.ypX
	local ypX1 = bufs.ypX1

	local ypHdrWords = table.create(20, 0)
	local ypHdrMidstate = table.create(8, 0)
	local ypIpadMid = table.create(8, 0)
	local ypOpadMid = table.create(8, 0)
	local ypKeyWords = table.create(8, 0)
	local ypWBuf = buffer.create(256 + 64)
	local ypWInner = buffer.create(256 + 64)
	buffer.writeu32(ypWInner, 4, 0x80000000)
	buffer.writeu32(ypWInner, 60, 544)
	local ypWOuter = buffer.create(256 + 64)
	buffer.writeu32(ypWOuter, 32, 0x80000000)
	buffer.writeu32(ypWOuter, 60, 768)

	local ypHmacH = table.create(8, 0)
	local ypHmacH2 = table.create(8, 0)
	local ypShaH = table.create(8, 0)
	local targetWords = buildTargetWordsLE("")

	local state = {
		ypV = ypV,
		ypS0 = ypS0,
		ypS1 = ypS1,
		ypS2 = ypS2,
		curS0 = curS0,
		curS1 = curS1,
		curS2 = curS2,
		ypB = ypB,
		ypX = ypX,
		ypX1 = ypX1,
		activeJobId = "",
		lastDigestHex = "",
		keepDigestHex = (recordLastDigest == true),
		ypPhase = 0,
		ypStep = 0,
		ypWrapPow2 = 1,
		ypWrapMask = 0,
		wByte = 0,
		ypB0 = 0,
		ypB1 = 0,
		ypB2 = 0,
		ypB3 = 0,
	}

	local function prepareJob(jobId: string, blobHex: string, targetHex: string)
		state.activeJobId = jobId
		targetWords = buildTargetWordsLE(targetHex)
		local rawBytes = hexToBytes(blobHex)
		local headerBytes = table.create(80, 0)
		if rawBytes then
			local n = math.min(80, #rawBytes)
			for i = 1, n do headerBytes[i] = rawBytes[i] end
		end
		for wi = 1, 20 do
			local o = (wi - 1) * 4 + 1
			ypHdrWords[wi] = bit32.bor(
				bit32.bor(bit32.lshift(headerBytes[o], 24), bit32.lshift(headerBytes[o + 1], 16)),
				bit32.bor(bit32.lshift(headerBytes[o + 2], 8), headerBytes[o + 3])
			)
		end
		for i = 1, 8 do ypHdrMidstate[i] = IV_SHA256[i] end
		sha256CompressHdrFirst(ypHdrMidstate, ypHdrWords, ypWBuf)
		state.ypPhase = 0
		state.ypStep = 0
	end

	local function beginNonce(curNonce: number)
		state.ypB0 = bit32.band(curNonce, 0xFF)
		state.ypB1 = bit32.band(bit32.rshift(curNonce, 8), 0xFF)
		state.ypB2 = bit32.band(bit32.rshift(curNonce, 16), 0xFF)
		state.ypB3 = bit32.band(bit32.rshift(curNonce, 24), 0xFF)
		local nonceBE = bswap32(curNonce)
		for i = 1, 8 do ypShaH[i] = ypHdrMidstate[i] end
		buffer.writeu32(ypWBuf, 0, ypHdrWords[17])
		buffer.writeu32(ypWBuf, 4, ypHdrWords[18])
		buffer.writeu32(ypWBuf, 8, ypHdrWords[19])
		buffer.writeu32(ypWBuf, 12, nonceBE)
		buffer.writeu32(ypWBuf, 16, 0x80000000)
		for bo = 20, 56, 4 do buffer.writeu32(ypWBuf, bo, 0) end
		buffer.writeu32(ypWBuf, 60, 640)
		sha256CompressWordsBuf(ypShaH, ypWBuf)

		for i = 1, 8 do
			ypIpadMid[i] = IV_SHA256[i]
			buffer.writeu32(ypWBuf, (i - 1) * 4, bit32.bxor(ypShaH[i], 0x36363636))
		end
		for bo = 32, 60, 4 do buffer.writeu32(ypWBuf, bo, 0x36363636) end
		sha256CompressWordsBuf(ypIpadMid, ypWBuf)

		for i = 1, 8 do
			ypOpadMid[i] = IV_SHA256[i]
			buffer.writeu32(ypWBuf, (i - 1) * 4, bit32.bxor(ypShaH[i], 0x5c5c5c5c))
		end
		for bo = 32, 60, 4 do buffer.writeu32(ypWBuf, bo, 0x5c5c5c5c) end
		sha256CompressWordsBuf(ypOpadMid, ypWBuf)

		state.ypStep = 1
		state.ypPhase = 1
	end

	local function runPbkdf2Phase1(): number
		local step = state.ypStep
		while step <= 4 do
			for i = 1, 8 do ypHmacH[i] = ypIpadMid[i] end
			buffer.writeu32(ypWInner, 0, step)
			sha256CompressWordsBuf(ypHmacH, ypWInner)
			for i = 1, 8 do
				ypHmacH2[i] = ypOpadMid[i]
				buffer.writeu32(ypWOuter, (i - 1) * 4, ypHmacH[i])
			end
			sha256CompressWordsBuf(ypHmacH2, ypWOuter)
			if step == 1 then
				for i = 1, 8 do ypKeyWords[i] = ypHmacH2[i] end
			end
			local bOff = (step - 1) * 32
			for i = 1, 8 do
				buffer.writeu32(ypB, bOff + (i - 1) * 4, bswap32(ypHmacH2[i]))
			end
			step = step + 1
		end
		permuteB128ToX1(ypB, ypX1)
		state.curS0, state.curS1, state.curS2 = ypS0, ypS1, ypS2
		state.ypStep = 0
		state.ypWrapPow2 = 1
		state.ypWrapMask = 0
		state.ypPhase = 2
		return 4
	end

	local function initR8FromPhase2()
		buffer.copy(ypV, 0, ypX1, 0, 128)
		local s0, s1, s2, wB = ypS0, ypS1, ypS2, 0
		for k = 1, 7 do
			local dstB = k * 128
			buffer.copy(ypV, dstB, ypV, dstB - 128, 128)
			s0, s1, s2, wB = ypBlockmixPwxform10_r1(ypV, dstB, s0, s1, s2, wB)
		end
		state.curS0, state.curS1, state.curS2, state.wByte = s0, s1, s2, wB
		state.ypStep = 0
		state.ypWrapPow2 = 1
		state.ypWrapMask = 0
		state.ypPhase = 3
	end

	local function finishNonce(): (string?, string?, string?)
		readBlock15KeyWords(ypX, ypWBuf)
		for i = 1, 8 do ypHmacH[i] = IV_SHA256[i] end
		sha256CompressWordsBuf(ypHmacH, ypWBuf)

		for i = 1, 8 do buffer.writeu32(ypWOuter, (i - 1) * 4, ypKeyWords[i]) end
		sha256CompressWordsBuf(ypHmacH, ypWOuter)

		xorKey64IpadToOpad(ypWBuf)
		for i = 1, 8 do ypHmacH2[i] = IV_SHA256[i] end
		sha256CompressWordsBuf(ypHmacH2, ypWBuf)

		for i = 1, 8 do buffer.writeu32(ypWOuter, (i - 1) * 4, ypHmacH[i]) end
		sha256CompressWordsBuf(ypHmacH2, ypWOuter)

		state.curS0, state.curS1, state.curS2 = ypS0, ypS1, ypS2
		state.ypPhase = 0

		if state.keepDigestHex then
			state.lastDigestHex = digestWordsToHex(ypHmacH2)
		end
		if hashMeetsTargetLE(ypHmacH2, targetWords) then
			local hexRes = state.keepDigestHex and state.lastDigestHex or digestWordsToHex(ypHmacH2)
			return state.activeJobId, string.format("%02x%02x%02x%02x", state.ypB0, state.ypB1, state.ypB2, state.ypB3), hexRes
		end
		return nil, nil, nil
	end

	return state, prepareJob, beginNonce, runPbkdf2Phase1, initR8FromPhase2, finishNonce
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

	local core, prepareJob, beginNonce, runPbkdf2Phase1, initR8FromPhase2, finishNonce = createCoreState(nil, false)

	local cachedCtrlEpoch = -1
	local cachedJobEpoch = -1
	local cActive = 0
	local cActiveWorkers = 1
	local cSliceBudgetSec = 0
	local cFrameSkip = 0
	local cKernelUnrolled = false
	local cBatchCap = 1024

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
	local cachedSlotIdx = 0
	local slotStr = "0"
	local nonce = 1
	local nonceEnd = 0
	local secPerYpStep = tonumber(st.initSecPerStep) or 0.00018
	local secPerYpSalsa = tonumber(st.initSecPerSalsa) or 0.000008
	local skipLeft = 0
	local exhaustedSentLease = -1

	local localTotalHashes = 0
	local localTotalSteps10 = 0
	local lastTelemetryFlush = os.clock()

	local benchInitDone = false
	local benchStep = 0
	local benchPow2 = 1
	local benchMask = 0
	local benchWByte = 0
	local benchS0, benchS1, benchS2 = core.ypS0, core.ypS1, core.ypS2
	local lastBenchGen = -1

	local conn: RBXScriptConnection? = nil
	local workerAlive = true

	local function syncJobAndClaimNonce(): boolean
		if cJobVer ~= activeJobVer or cLeaseId ~= activeLeaseId then
			if cBlob == "" then
				return false
			end
			if cJobVer ~= activeJobVer or cBlob ~= activeBlob then
				prepareJob(cJobId, cBlob, cTarget)
				activeBlob = cBlob
			end
			activeJobVer = cJobVer
			activeLeaseId = cLeaseId
			nonce = 1
			nonceEnd = 0
			core.ypPhase = 0
			core.ypStep = 0
		end
		if nonce > nonceEnd then
			local claimStart = tonumber(SharedTable.increment(st, "nextNonce", cChunkSize)) or (cNonceEnd + 1)
			if claimStart > cNonceEnd then
				return false
			end
			nonce = claimStart
			nonceEnd = math.min(cNonceEnd, claimStart + cChunkSize - 1)
		end
		return true
	end

	local function refreshEpochs()
		local ctrlEpoch = tonumber(st.ctrlEpoch) or 0
		if ctrlEpoch ~= cachedCtrlEpoch then
			cachedCtrlEpoch = ctrlEpoch
			cActive = tonumber(st.active) or 0
			cActiveWorkers = tonumber(st.activeWorkers) or 1
			cSliceBudgetSec = tonumber(st.sliceBudgetSec) or 0
			cFrameSkip = tonumber(st.frameSkip) or 0
			cKernelUnrolled = (tonumber(st.kernelMode) or 0) == 1
			cBatchCap = math.clamp(tonumber(st.maxBatchSteps) or 1024, 128, 2048)
		end
		local jobEpoch = tonumber(st.jobEpoch) or 0
		if jobEpoch ~= cachedJobEpoch then
			cachedJobEpoch = jobEpoch
			cJobVer = tonumber(st.jobVer) or 0
			cLeaseId = tonumber(st.leaseId) or 0
			cCleanJobs = (tonumber(st.cleanJobs) or 1) ~= 0
			cNonceEnd = tonumber(st.nonceEnd) or 0
			cChunkSize = math.max(1, tonumber(st.chunkSize) or 64)
			cJobId = tostring(st.jobId or "")
			cBlob = tostring(st.blob or "")
			cTarget = tostring(st.target or "")
		end
	end

	local function flushSlotTelemetry(now: number)
		if cachedSlotIdx > 0 then
			st["h_" .. slotStr] = localTotalHashes
			st["s_" .. slotStr] = localTotalSteps10
			lastTelemetryFlush = now
		end
	end

	local function shutdownWorker()
		workerAlive = false
		if conn then
			conn:Disconnect()
			conn = nil
		end
		core = nil :: any
		benchS0 = nil :: any
		benchS1 = nil :: any
		benchS2 = nil :: any
	end

	local function stepFrame()
		if not workerAlive or st.runId ~= expectedRunId then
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

		-- Multi-frame real 2.19 MiB Yespower cache & Big-Core sweep (runs BEFORE HTTP GET)
		local bMode = tonumber(st.benchMode) or 0
		if bMode == 1 then
			local activeBenchW = tonumber(st.benchActiveW) or 1
			if cachedSlotIdx > activeBenchW then
				return
			end
			if not benchInitDone then
				benchInitDone = true
				for i = 0, 255 do
					buffer.writeu32(core.ypX, i * 4, bit32.bxor(0x517cc1b7 + i * 0x27d4eb2f, cachedSlotIdx * 0x9e3779b9))
				end
				for i = 0, 2048 do
					buffer.copy(core.ypV, i * 1024, core.ypX, 0, 1024)
				end
				for i = 0, 8191 do
					buffer.writeu32(core.ypS0, i * 4, bit32.bxor(0x9e3779b9 + i * 0x85ebca6b, cachedSlotIdx))
					buffer.writeu32(core.ypS1, i * 4, bit32.bxor(0xc2b2ae35 + i * 0x27d4eb2f, cachedSlotIdx))
					buffer.writeu32(core.ypS2, i * 4, bit32.bxor(0x165667b1 + i * 0x9e3779b9, cachedSlotIdx))
				end
			end
			local bGen = tonumber(st.benchGen) or 0
			if bGen ~= lastBenchGen then
				lastBenchGen = bGen
				benchStep = 0
				benchPow2 = 1
				benchMask = 0
				benchWByte = 0
				benchS0, benchS1, benchS2 = core.ypS0, core.ypS1, core.ypS2
			end
			local bSlice = tonumber(st.benchSliceSec) or 0.035
			local bUnroll = (tonumber(st.kernelMode) or 0) == 1
			local bNow = os.clock()
			local bDeadline = bNow + bSlice
			local doneSteps = 0
			local sliceCpu = 0
			while bNow < bDeadline do
				local rem = bDeadline - bNow
				local safeN = math.clamp(math.floor((rem * 0.94) / math.max(secPerYpStep, 1e-6)), 1, 512)
				local stepEnd = math.min(2047, benchStep + safeN - 1)
				local t0 = bNow
				if bUnroll then
					benchPow2, benchMask, benchS0, benchS1, benchS2, benchWByte = runPhase3SliceUnroll(
						core.ypV, benchS0, benchS1, benchS2, benchStep, stepEnd, benchPow2, benchMask, benchWByte
					)
				else
					benchPow2, benchMask, benchS0, benchS1, benchS2, benchWByte = runPhase3SliceLoop(
						core.ypV, benchS0, benchS1, benchS2, benchStep, stepEnd, benchPow2, benchMask, benchWByte
					)
				end
				local t1 = os.clock()
				local dtRun = t1 - t0
				sliceCpu = sliceCpu + dtRun
				local nSteps = stepEnd - benchStep + 1
				doneSteps = doneSteps + nSteps
				if nSteps > 0 and dtRun > 0 then
					secPerYpStep = (secPerYpStep * 0.7) + ((dtRun / nSteps) * 0.3)
				end
				benchStep = stepEnd + 1
				if benchStep >= 2048 then
					benchStep = 0; benchPow2 = 1; benchMask = 0; benchWByte = 0
					benchS0, benchS1, benchS2 = core.ypS0, core.ypS1, core.ypS2
				end
				bNow = t1
			end
			local bsKey = "bs_" .. slotStr
			local btKey = "bt_" .. slotStr
			st[bsKey] = (tonumber(st[bsKey]) or 0) + doneSteps
			st[btKey] = (tonumber(st[btKey]) or 0) + sliceCpu
			return
		end

		refreshEpochs()

		if cActive ~= 1 then
			if cActive == -1 then
				core.ypPhase = 0
			end
			return
		end

		if core.ypPhase == 0 and cachedSlotIdx > cActiveWorkers then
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

		if (cJobVer ~= activeJobVer or cLeaseId ~= activeLeaseId) and not (core.ypPhase > 0 and not cCleanJobs and core.activeJobId ~= "") then
			if cachedSlotIdx > cActiveWorkers then
				core.ypPhase = 0
				core.ypStep = 0
				return
			end
			if not syncJobAndClaimNonce() then
				exhaustedSentLease = activeLeaseId
				flushSlotTelemetry(os.clock())
				if commChannel then
					task.synchronize()
					commChannel:Fire("SLOT_EXHAUSTED", activeLeaseId, cachedSlotIdx)
				end
				return
			end
		end

		local nowT = os.clock()
		local deadline = nowT + cSliceBudgetSec
		local sliceHashes = 0
		local sliceSteps = 0
		local stepWorkDone = 0
		local salsaWorkDone = 0
		local tStepPhase = 0
		local tSalsaPhase = 0
		local foundJob, foundNonce, foundRes = nil, nil, nil
		local hitExhausted = false

		-- Preemption check interval (~45ms max) keeps cleanJobs aborts fast inside 250ms+ slices
		local preemptStepCap = math.clamp(math.floor(0.045 / math.max(secPerYpStep, 1e-6)), 128, cBatchCap)

		while nowT < deadline do
			local remSec = deadline - nowT
			if (sliceSteps > 0 or sliceHashes > 0) and remSec <= (secPerYpStep * 0.35) then
				break
			end

			local curPhase = core.ypPhase
			if curPhase == 0 then
				refreshEpochs()
				if cActive ~= 1 or cachedSlotIdx > cActiveWorkers then
					break
				end
				if not syncJobAndClaimNonce() then
					hitExhausted = true
					break
				end
				local curNonce = nonce
				nonce = nonce + 1
				beginNonce(curNonce)
				nowT = os.clock()
			elseif curPhase == 1 then
				sliceSteps = sliceSteps + runPbkdf2Phase1()
				nowT = os.clock()
			elseif curPhase == 2 then
				local safeS = math.clamp(math.floor((remSec * 0.94) / math.max(secPerYpSalsa, 1e-6)), 2, 768)
				local sStepEnd = math.min(767, core.ypStep + safeS - 1)
				local ts0 = nowT
				core.ypWrapPow2, core.ypWrapMask = runPhase2Slice(
					core.ypS0, core.ypS1, core.ypS2, core.ypX1,
					core.ypStep, sStepEnd, core.ypWrapPow2, core.ypWrapMask
				)
				local ts1 = os.clock()
				tSalsaPhase = tSalsaPhase + (ts1 - ts0)
				local doneS = (sStepEnd - core.ypStep + 1)
				sliceSteps = sliceSteps + doneS * 0.1
				salsaWorkDone = salsaWorkDone + doneS
				core.ypStep = sStepEnd + 1
				if core.ypStep >= 768 then
					initR8FromPhase2()
					nowT = os.clock()
				else
					nowT = ts1
				end
			elseif curPhase == 3 then
				local safeN = math.clamp(math.floor((remSec * 0.94) / math.max(secPerYpStep, 1e-6)), 1, preemptStepCap)
				local stepEnd = math.min(2047, core.ypStep + safeN - 1)
				local tp0 = nowT
				if cKernelUnrolled then
					core.ypWrapPow2, core.ypWrapMask, core.curS0, core.curS1, core.curS2, core.wByte = runPhase3SliceUnroll(
						core.ypV, core.curS0, core.curS1, core.curS2,
						core.ypStep, stepEnd, core.ypWrapPow2, core.ypWrapMask, core.wByte
					)
				else
					core.ypWrapPow2, core.ypWrapMask, core.curS0, core.curS1, core.curS2, core.wByte = runPhase3SliceLoop(
						core.ypV, core.curS0, core.curS1, core.curS2,
						core.ypStep, stepEnd, core.ypWrapPow2, core.ypWrapMask, core.wByte
					)
				end
				local tp1 = os.clock()
				tStepPhase = tStepPhase + (tp1 - tp0)
				nowT = tp1
				local doneN = (stepEnd - core.ypStep + 1)
				sliceSteps = sliceSteps + doneN
				stepWorkDone = stepWorkDone + doneN
				core.ypStep = stepEnd + 1
				if core.ypStep >= 2048 then
					buffer.copy(core.ypX, 0, core.ypV, 2048 * 1024, 1024)
					core.ypStep = 0
					core.ypPhase = 4
				elseif (tonumber(st.jobEpoch) or 0) ~= cachedJobEpoch then
					refreshEpochs()
					if cCleanJobs and (cJobVer ~= activeJobVer or cLeaseId ~= activeLeaseId) then
						core.ypPhase = 0
						core.ypStep = 0
					end
				end
			elseif curPhase == 4 then
				local safeN = math.clamp(math.floor((remSec * 0.94) / math.max(secPerYpStep, 1e-6)), 1, preemptStepCap)
				local stepEnd = math.min(683, core.ypStep + safeN - 1)
				local tp0 = nowT
				if cKernelUnrolled then
					core.curS0, core.curS1, core.curS2, core.wByte = runPhase4SliceUnroll(
						core.ypV, core.ypX, core.curS0, core.curS1, core.curS2, core.ypStep, stepEnd, core.wByte
					)
				else
					core.curS0, core.curS1, core.curS2, core.wByte = runPhase4SliceLoop(
						core.ypV, core.ypX, core.curS0, core.curS1, core.curS2, core.ypStep, stepEnd, core.wByte
					)
				end
				local tp1 = os.clock()
				tStepPhase = tStepPhase + (tp1 - tp0)
				local doneN = (stepEnd - core.ypStep + 1)
				sliceSteps = sliceSteps + doneN
				stepWorkDone = stepWorkDone + doneN
				core.ypStep = stepEnd + 1
				if core.ypStep >= 684 then
					local sj, sn, sr = finishNonce()
					sliceHashes = sliceHashes + 1
					if sj and sn and sr then
						foundJob, foundNonce, foundRes = sj, sn, sr
						break
					end
					nowT = os.clock()
				else
					nowT = tp1
					if (tonumber(st.jobEpoch) or 0) ~= cachedJobEpoch then
						refreshEpochs()
						if cCleanJobs and (cJobVer ~= activeJobVer or cLeaseId ~= activeLeaseId) then
							core.ypPhase = 0
							core.ypStep = 0
						end
					end
				end
			end
		end

		if stepWorkDone > 0 and tStepPhase > 0 then
			secPerYpStep = (secPerYpStep * 0.7) + ((tStepPhase / stepWorkDone) * 0.3)
		end
		if salsaWorkDone > 0 and tSalsaPhase > 0 then
			secPerYpSalsa = (secPerYpSalsa * 0.7) + ((tSalsaPhase / salsaWorkDone) * 0.3)
		end

		localTotalHashes = localTotalHashes + sliceHashes
		localTotalSteps10 = localTotalSteps10 + math.round(sliceSteps * 10)

		local nowDone = os.clock()
		if foundJob or hitExhausted or (nowDone - lastTelemetryFlush) >= 0.20 then
			flushSlotTelemetry(nowDone)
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
			while workerAlive and st.runId == expectedRunId do
				task.desynchronize()
				stepFrame()
				RunService.Heartbeat:Wait()
			end
		end)
	end
	return
end

-- ============================================================================
-- Mode 2: Module API (Single-Core Engine + Pre-HTTP Micro-Benchmarks + KAT)
-- ============================================================================
local function createEngine(
	onShareFound: (string, string, string) -> (),
	preBuffers: WorkerBuffers?,
	initSecPerStep: number?,
	initSecPerSalsa: number?,
	useUnrolledKernel: boolean?,
	maxBatchCap: number?,
	recordLastDigest: boolean?
)
	local core, prepareJob, beginNonce, runPbkdf2Phase1, initR8FromPhase2, finishNonce = createCoreState(preBuffers, recordLastDigest)

	local secPerYpStep = initSecPerStep or 0.00018
	local secPerYpSalsa = initSecPerSalsa or 0.000008
	local kernelUnrolled = (useUnrolledKernel == true)
	local batchCap = math.clamp(maxBatchCap or 1024, 128, 2048)

	local function runSlice(
		sliceBudgetSec: number,
		nonce: number,
		nonceEnd: number,
		nonceStride: number,
		stopOnNonceBoundary: () -> boolean,
		keepAliveFn: () -> boolean
	): (number, number, number, boolean)
		local nowT = os.clock()
		local deadline = nowT + sliceBudgetSec
		local sliceCount = 0
		local sliceSteps = 0
		local stepWorkDone = 0
		local salsaWorkDone = 0
		local tStepPhase = 0
		local tSalsaPhase = 0
		local exhausted = false
		local preemptStepCap = math.clamp(math.floor(0.045 / math.max(secPerYpStep, 1e-6)), 128, batchCap)

		while keepAliveFn() do
			local remSec = deadline - nowT
			if remSec <= 0 then
				break
			end
			if (sliceSteps > 0 or sliceCount > 0) and remSec <= (secPerYpStep * 0.35) then
				break
			end

			local curPhase = core.ypPhase
			if curPhase == 0 then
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
				nowT = os.clock()
			elseif curPhase == 1 then
				sliceSteps = sliceSteps + runPbkdf2Phase1()
				nowT = os.clock()
			elseif curPhase == 2 then
				local safeS = math.clamp(math.floor((remSec * 0.94) / math.max(secPerYpSalsa, 1e-6)), 2, 768)
				local sStepEnd = math.min(767, core.ypStep + safeS - 1)
				local ts0 = nowT
				core.ypWrapPow2, core.ypWrapMask = runPhase2Slice(
					core.ypS0, core.ypS1, core.ypS2, core.ypX1,
					core.ypStep, sStepEnd, core.ypWrapPow2, core.ypWrapMask
				)
				local ts1 = os.clock()
				tSalsaPhase = tSalsaPhase + (ts1 - ts0)
				local doneS = (sStepEnd - core.ypStep + 1)
				sliceSteps = sliceSteps + doneS * 0.1
				salsaWorkDone = salsaWorkDone + doneS
				core.ypStep = sStepEnd + 1
				if core.ypStep >= 768 then
					initR8FromPhase2()
					nowT = os.clock()
				else
					nowT = ts1
				end
			elseif curPhase == 3 then
				local safeN = math.clamp(math.floor((remSec * 0.94) / math.max(secPerYpStep, 1e-6)), 1, preemptStepCap)
				local stepEnd = math.min(2047, core.ypStep + safeN - 1)
				local tp0 = nowT
				if kernelUnrolled then
					core.ypWrapPow2, core.ypWrapMask, core.curS0, core.curS1, core.curS2, core.wByte = runPhase3SliceUnroll(
						core.ypV, core.curS0, core.curS1, core.curS2,
						core.ypStep, stepEnd, core.ypWrapPow2, core.ypWrapMask, core.wByte
					)
				else
					core.ypWrapPow2, core.ypWrapMask, core.curS0, core.curS1, core.curS2, core.wByte = runPhase3SliceLoop(
						core.ypV, core.curS0, core.curS1, core.curS2,
						core.ypStep, stepEnd, core.ypWrapPow2, core.ypWrapMask, core.wByte
					)
				end
				local tp1 = os.clock()
				tStepPhase = tStepPhase + (tp1 - tp0)
				nowT = tp1
				local doneN = (stepEnd - core.ypStep + 1)
				sliceSteps = sliceSteps + doneN
				stepWorkDone = stepWorkDone + doneN
				core.ypStep = stepEnd + 1
				if core.ypStep >= 2048 then
					buffer.copy(core.ypX, 0, core.ypV, 2048 * 1024, 1024)
					core.ypStep = 0
					core.ypPhase = 4
				elseif stopOnNonceBoundary() then
					break
				end
			elseif curPhase == 4 then
				local safeN = math.clamp(math.floor((remSec * 0.94) / math.max(secPerYpStep, 1e-6)), 1, preemptStepCap)
				local stepEnd = math.min(683, core.ypStep + safeN - 1)
				local tp0 = nowT
				if kernelUnrolled then
					core.curS0, core.curS1, core.curS2, core.wByte = runPhase4SliceUnroll(
						core.ypV, core.ypX, core.curS0, core.curS1, core.curS2, core.ypStep, stepEnd, core.wByte
					)
				else
					core.curS0, core.curS1, core.curS2, core.wByte = runPhase4SliceLoop(
						core.ypV, core.ypX, core.curS0, core.curS1, core.curS2, core.ypStep, stepEnd, core.wByte
					)
				end
				local tp1 = os.clock()
				tStepPhase = tStepPhase + (tp1 - tp0)
				local doneN = (stepEnd - core.ypStep + 1)
				sliceSteps = sliceSteps + doneN
				stepWorkDone = stepWorkDone + doneN
				core.ypStep = stepEnd + 1
				if core.ypStep >= 684 then
					local sj, sn, sr = finishNonce()
					sliceCount = sliceCount + 1
					if sj and sn and sr then
						onShareFound(sj, sn, sr)
					end
					nowT = os.clock()
				else
					nowT = tp1
					if stopOnNonceBoundary() then
						break
					end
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
		setKernelUnrolled = function(u: boolean)
			kernelUnrolled = u
		end,
		setRecordDigest = function(rec: boolean)
			core.keepDigestHex = rec
		end,
		setBatchCap = function(cap: number)
			batchCap = math.clamp(cap, 128, 2048)
		end,
		getLastDigestHex = function(): string
			return core.lastDigestHex
		end,
		getPhase = function(): number
			return core.ypPhase
		end,
		resetPhase = function()
			core.ypPhase = 0
			core.ypStep = 0
		end,
	}
end

local function benchmarkSingleCore(
	RunService: any,
	benchBudgetSec: number,
	isActiveFn: () -> boolean,
	katBudgetSec: number?
)
	local buffers = allocateWorkerBuffers()
	local ypV, ypS0, ypS1, ypS2 = buffers.ypV, buffers.ypS0, buffers.ypS1, buffers.ypS2
	local ypX, ypX1 = buffers.ypX, buffers.ypX1

	for i = 0, 31 do
		buffer.writeu32(ypX1, i * 4, bit32.bxor(0x9e3779b9 + i * 0x85ebca6b, bit32.lshift(i + 1, 16)))
	end
	for i = 0, 255 do
		buffer.writeu32(ypX, i * 4, bit32.bxor(0x517cc1b7 + i * 0x27d4eb2f, bit32.lshift(i + 7, 13)))
	end
	for i = 0, 8191 do
		buffer.writeu32(ypS0, i * 4, bit32.bxor(0x9e3779b9 + i * 0x85ebca6b, 1))
		buffer.writeu32(ypS1, i * 4, bit32.bxor(0xc2b2ae35 + i * 0x27d4eb2f, 2))
		buffer.writeu32(ypS2, i * 4, bit32.bxor(0x165667b1 + i * 0x9e3779b9, 3))
	end

	-- Probe SHA-256 + Salsa20/2 + 2.19 MiB page fault + 4-step guard
	local probeH = table.create(8, 0)
	for i = 1, 8 do probeH[i] = IV_SHA256[i] end
	local probeW = buffer.create(256 + 64)
	for i = 0, 15 do buffer.writeu32(probeW, i * 4, 0x12345670 + i) end
	local tSha0 = os.clock()
	for _ = 1, 32 do sha256CompressWordsBuf(probeH, probeW) end
	local secPerShaBlock = math.max(os.clock() - tSha0, 1e-6) / 32

	local tSalsa0 = os.clock()
	local _, _ = runPhase2Slice(ypS0, ypS1, ypS2, ypX1, 0, 63, 1, 0)
	local secPerSalsa = math.max(os.clock() - tSalsa0, 1e-6) / 64

	local pS0, pS1, pS2, pWByte = ypS0, ypS1, ypS2, 0
	for _ = 1, 7 do
		pS0, pS1, pS2, pWByte = ypBlockmixPwxform10_r1(ypX, 0, pS0, pS1, pS2, pWByte)
	end
	for slot = 0, 2048 do
		buffer.copy(ypV, slot * 1024, ypX, 0, 1024)
	end

	local pow2, mask = 1, 0
	local tGuard0 = os.clock()
	pow2, mask, pS0, pS1, pS2, pWByte = runPhase3SliceLoop(ypV, pS0, pS1, pS2, 0, 3, pow2, mask, pWByte)
	local estP3 = math.max(os.clock() - tGuard0, 1e-6) / 4

	-- Warm-up + Mirrored A/B probe (A, B, B, A) removes cold-JIT / cache bias
	local stepsAB = math.clamp(math.floor(0.0040 / math.max(estP3, 1e-6)), 12, 160)
	if isActiveFn() then RunService.Heartbeat:Wait() end
	pow2, mask, pS0, pS1, pS2, pWByte = runPhase3SliceLoop(ypV, pS0, pS1, pS2, 4, 11, pow2, mask, pWByte)
	pow2, mask, pS0, pS1, pS2, pWByte = runPhase3SliceUnroll(ypV, pS0, pS1, pS2, 12, 19, pow2, mask, pWByte)

	if isActiveFn() then RunService.Heartbeat:Wait() end
	local s0 = 20
	local tA1 = os.clock()
	pow2, mask, pS0, pS1, pS2, pWByte = runPhase3SliceLoop(ypV, pS0, pS1, pS2, s0, s0 + stepsAB - 1, pow2, mask, pWByte)
	local dtA1 = os.clock() - tA1
	s0 = s0 + stepsAB

	local tB1 = os.clock()
	pow2, mask, pS0, pS1, pS2, pWByte = runPhase3SliceUnroll(ypV, pS0, pS1, pS2, s0, s0 + stepsAB - 1, pow2, mask, pWByte)
	local dtB1 = os.clock() - tB1
	s0 = s0 + stepsAB

	if isActiveFn() then RunService.Heartbeat:Wait() end
	local tB2 = os.clock()
	pow2, mask, pS0, pS1, pS2, pWByte = runPhase3SliceUnroll(ypV, pS0, pS1, pS2, s0, s0 + stepsAB - 1, pow2, mask, pWByte)
	local dtB2 = os.clock() - tB2
	s0 = s0 + stepsAB

	local tA2 = os.clock()
	pow2, mask, pS0, pS1, pS2, pWByte = runPhase3SliceLoop(ypV, pS0, pS1, pS2, s0, s0 + stepsAB - 1, pow2, mask, pWByte)
	local dtA2 = os.clock() - tA2

	local secPerPhase3Loop = math.max(dtA1 + dtA2, 1e-6) / (stepsAB * 2)
	local secPerPhase3Unroll = math.max(dtB1 + dtB2, 1e-6) / (stepsAB * 2)
	local selectedKernel = (secPerPhase3Unroll < secPerPhase3Loop * 0.985) and "unrolled" or "looped"
	local secPerPhase3 = (selectedKernel == "unrolled") and secPerPhase3Unroll or secPerPhase3Loop

	-- Phase 4 probe
	if isActiveFn() then RunService.Heartbeat:Wait() end
	local steps4 = math.clamp(math.floor(0.0045 / math.max(secPerPhase3 * 1.2, 1e-6)), 12, 128)
	local tP4_0 = os.clock()
	if selectedKernel == "unrolled" then
		pS0, pS1, pS2, pWByte = runPhase4SliceUnroll(ypV, ypX, pS0, pS1, pS2, 0, steps4 - 1, pWByte)
	else
		pS0, pS1, pS2, pWByte = runPhase4SliceLoop(ypV, ypX, pS0, pS1, pS2, 0, steps4 - 1, pWByte)
	end
	local secPerPhase4 = math.max(os.clock() - tP4_0, 1e-6) / steps4

	local secPerStep = secPerPhase3 * (2048 / 2732) + secPerPhase4 * (684 / 2732)
	local estHashTimeSec = (15 * secPerShaBlock) + (768 * secPerSalsa) + (2732 * secPerStep)
	local singleCoreHps = 1.0 / math.max(estHashTimeSec, 1e-6)
	local exactStepWeight = DEFAULT_YP_TIDE_WEIGHT
	local nativeLikely = (secPerStep < 0.00018)
	local maxBatchSteps = (secPerStep <= 0.000035) and 2048 or ((secPerStep <= 0.000080) and 1024 or ((secPerStep <= 0.000160) and 512 or 256))

	-- Deterministic Full KAT Self-Test (always executed pre-HTTP to validate kernel integrity)
	local katSliceSec = math.max(katBudgetSec or 0.045, benchBudgetSec or 0.015)
	local katPassed = false
	if isActiveFn() then
		local katEngine = createEngine(
			function() end, buffers, secPerStep, secPerSalsa,
			(selectedKernel == "unrolled"), maxBatchSteps, true
		)
		katEngine.prepareJob("KAT", KAT_HEADER_HEX, "00000000")
		local katNonce = 0x4f4e4d4c
		local katCpu = 0
		for _ = 1, 400 do
			if not isActiveFn() then break end
			local t0 = os.clock()
			local nextN, doneCount = katEngine.runSlice(katSliceSec, katNonce, 0x4f4e4d4c, 1, function() return false end, isActiveFn)
			katCpu = katCpu + (os.clock() - t0)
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
			for _ = 1, 400 do
				if not isActiveFn() then break end
				local t0 = os.clock()
				local nextN, doneCount = katEngine.runSlice(katSliceSec, katNonce, 0x4f4e4d4c, 1, function() return false end, isActiveFn)
				katCpu2 = katCpu2 + (os.clock() - t0)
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
		buffers = buffers,
	}
end

return {
	DEFAULT_YP_TIDE_WEIGHT = DEFAULT_YP_TIDE_WEIGHT,
	WORK_UNIT_SCALE = WORK_UNIT_SCALE,
	KAT_HEADER_HEX = KAT_HEADER_HEX,
	KAT_EXPECTED_HEX = KAT_EXPECTED_HEX,
	createEngine = createEngine,
	benchmarkSingleCore = benchmarkSingleCore,
}
-- === END OF YespowerTide.luau PART 2/2 ===
