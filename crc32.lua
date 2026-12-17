-- TODO put this somewhere else
local ffi = require 'ffi'
local assert = require 'ext.assert'

local uint8_t_p = ffi.typeof'uint8_t*'
local uint32_t_1 = ffi.typeof'uint32_t[1]'

local function crc32(data, len)
	len = len or (type(data) == 'string' and #data or error("expected length or string"))
	local p = ffi.cast(uint8_t_p, data)
	assert.ne(p, nil)
	local endp = p + len
	local hash = uint32_t_1(0xffffffff)
	while p < endp do
		hash[0] = hash[0] ~ p[0]
		p = p + 1
		for j=0,7 do
			if (hash[0] & 1) ~= 0 then
				hash[0] = (hash[0] >> 1) ~ 0xedb88320
			else
				hash[0] = hash[0] >> 1
			end
		end
	end
	return ~hash[0]
end

-- validate
assert.eq(bit.tohex(crc32'123456789'), 'cbf43926')

return crc32
