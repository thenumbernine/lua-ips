#!/usr/bin/env luajit
--[[
i have a crappy bps impl in ips.lua , partly crappy cuz i first wrote that to be lua 5.1 and not be ffi based, which means it has to use slow mechanisms for bit ops, and then shoehorned in everything since then
so here is me starting fresh, if it works well then i'll just cut bps out of ips.lua

using https://floating.muncher.se/byuu/bps/bps_spec.html
--]]
local ffi = require 'ffi'
local assert = require 'ext.assert'
require 'ffi.req' 'c.string'
local crc32 = require 'ips.crc32'

local function run(srcROM, patch)
	local srcptr = ffi.cast('uint8_t*', srcROM)

	local patchsize = #patch
	local patchptr = ffi.cast('uint8_t*', patch)
	local patchofs = 0

	assert.eq(ffi.string(patchptr + patchofs, 4), 'BPS1', "bad sig")
	patchofs=patchofs+4

	local function decode()
		local vl = ffi.new('uint64_t[1]', 0)-- 8 bytes = uint64_t max for now
		local maxsize = ffi.sizeof(vl)
		local vb = ffi.cast('uint8_t*', vl)
		local vi = 0
		local dstv = ffi.cast('uint16_t*', vb+vi)
		local bit = 0
		while true do
			assert.lt(patchofs, patchsize, "stepped past the end of the patch file")
			local n = patchptr[patchofs]
			patchofs = patchofs + 1
			assert.le(0, patchofs)
			dstv[0] = dstv[0] + ((n & 0x7f) << bit)
			if n & 0x80 ~= 0 then break end
			bit = bit + 7
			if bit > 8 then
				bit = bit - 8
				vi = vi + 1
				if vi + 2 >= maxsize then error("vle int overflow") end
				dstv = ffi.cast('uint16_t*', vb+vi)
			end
			dstv[0] = dstv[0] + (1 << bit)
		end
		--[[ for luajit
		return vl[0]
		--]]
		-- [[ but for lua-ffi-wasm I haven't got numbers-vs-cdata-numbers working just yet so...
		return tonumber(vl[0])
		--]]
	end

	local srcsize = decode()
	--DEBUG:print('source size', srcsize)
	assert.len(srcROM, srcsize, "src data file size")

	local dstsize = decode()
	--DEBUG:print('dest size', dstsize)
	local dstROM = ffi.new('uint8_t[?]', dstsize)
	ffi.fill(dstROM, 0, dstsize)

	local metadatasize = decode()
	--DEBUG:print('metadata size', metadatasize)

	if metadatasize >  0 then
		assert.le(patchofs + metadatasize, patchsize)
	--DEBUG:print('metadata', ffi.string(patchptr + patchofs, metadatasize))
		patchofs = patchofs + metadatasize
	end


	-- read footer
	assert.le(patchofs, patchsize - 12, "no room for footer")
	local patchCRC32 = ffi.cast('uint32_t*', patchptr + (patchsize - 4))[0] patchsize = patchsize - 4
	--DEBUG:print('patchCRC32 = '..bit.tohex(patchCRC32))
	assert.eq(bit.tohex(patchCRC32), bit.tohex(crc32(patchptr, patchsize)), "patch crc32 mismatch")

	local dstCRC32 = ffi.cast('uint32_t*', patchptr + (patchsize - 4))[0] patchsize = patchsize - 4
	--DEBUG:print('dstCRC32 = '..bit.tohex(dstCRC32))

	local srcCRC32 = ffi.cast('uint32_t*', patchptr + (patchsize - 4))[0] patchsize = patchsize - 4
	--DEBUG:print('srcCRC32 = '..bit.tohex(srcCRC32))
	assert.eq(bit.tohex(srcCRC32), bit.tohex(crc32(srcptr, srcsize)), "src crc32 mismatch")

	--DEBUG:print'startingloop'
	local dstofs = 0
	local srcrelofs = 0
	local dstrelofs = 0
	while patchofs < patchsize do
		local value = decode()
		local op = value & 3
		local len = (value >> 2) + 1
	--DEBUG:print(
	--DEBUG:'srcofs='..bit.tohex(patchofs)
	--DEBUG:..' op='..bit.tohex(op, 1)
	--DEBUG:..' len='..bit.tohex(len)
	--DEBUG:..' srcrelofs='..bit.tohex(srcrelofs)
	--DEBUG:..' dstofs='..bit.tohex(dstofs)
	--DEBUG:..' dstrelofs='..bit.tohex(dstrelofs)
	--DEBUG:)
		if op == 0 then		-- source read
			assert.le(dstofs + len, dstsize)
			assert.le(dstofs + len, srcsize)
			-- [[
			ffi.copy(dstROM + dstofs, srcptr + dstofs, len)
			dstofs = dstofs + len
			--]]
			--[[
			while len > 0 do
				len = len - 1
				dstROM[dstofs] = srcptr[dstofs]
				dstofs = dstofs + 1
			end
			--]]
		elseif op == 1 then	-- target read
			assert.le(dstofs + len, dstsize)
			assert.le(patchofs + len, patchsize)
			-- [[
			ffi.copy(dstROM + dstofs, patchptr + patchofs, len)
			dstofs = dstofs + len
			patchofs = patchofs + len
			--]]
			--[[
			while len > 0 do
				len = len - 1
				assert.lt(dstofs, dstsize)
				assert.lt(patchofs, patchsize)
				dstROM[dstofs] = patchptr[patchofs]
				patchofs = patchofs + 1
				dstofs = dstofs + 1
			end
			--]]
		elseif op == 2 then	-- source copy
			local data = decode()
			if data & 1 ~= 0 then
				srcrelofs = srcrelofs - (data >> 1)
			else
				srcrelofs = srcrelofs + (data >> 1)
			end
			assert.le(dstofs + len, dstsize)
			assert.le(0, srcrelofs)
			assert.le(srcrelofs + len, srcsize)
			-- [[
			ffi.copy(dstROM + dstofs, srcptr + srcrelofs, len)
			srcrelofs = srcrelofs + len
			dstofs = dstofs + len
			--]]
			--[[
			while len > 0 do
				len = len - 1
				assert.lt(dstofs, dstsize)
				assert.lt(srcrelofs, srcsize)
				dstROM[dstofs] = srcptr[srcrelofs]
				dstofs = dstofs + 1
				srcrelofs = srcrelofs + 1
			end
			--]]
		elseif op == 3 then
			local data = decode()
			if data & 1 ~= 0 then
				dstrelofs = dstrelofs - (data >> 1)
			else
				dstrelofs = dstrelofs + (data >> 1)
			end
			assert.le(dstofs + len, dstsize)
			assert.le(0, dstrelofs)
			assert.le(dstrelofs + len, dstsize)
			while len > 0 do
				len = len - 1
	--DEBUG:assert.lt(dstofs, dstsize)
	--DEBUG:assert.lt(dstrelofs, dstsize)
				dstROM[dstofs] = dstROM[dstrelofs]
				dstofs = dstofs + 1
				dstrelofs = dstrelofs + 1
			end
		end
	end
	--DEBUG:print'done'

	assert.eq(bit.tohex(dstCRC32), bit.tohex(crc32(dstROM, dstsize)), "dst crc32 mismatch")

	return ffi.string(dstROM, dstsize)
end

-- CLI:
if select('#', ...) > 0
-- avoid `require 'ips.bps'`
and ... ~= 'ips.bps'
then
	local datafile, patchfile, outfile  = ...
	if not datafile or not patchfile or not outfile then
		io.stderr:write('expected ips <datafile> <patchfile> <outfile>\n'
			..'got '..table.concat({...}, ' ')..'\n')
		os.exit(1)
	end
	local path = require 'ext.path'
	local result = run(
		assert(path(datafile):read()),
		assert(path(patchfile):read())
	)
	assert(path(outfile):write(result))
end

return run
