#!/usr/bin/env luajit
--[[
more of me being lazy ...
this is just an imgui -> sdl file io for open-file to choose file and patch
--]]
local path = require 'ext.path'
local OpenControl = require 'sdl.filectl'.Open
local SaveControl = require 'sdl.filectl'.Save
local crc32 = require 'ips.crc32'
local bps = require 'ips.bps'
local ig = require 'imgui'

local App = require 'imgui.app':subclass()

function App:initGL(...)
	App.super.initGL(self, ...)

	self.menuOpenROM = OpenControl(self.window)
	self.menuOpenPatch = OpenControl(self.window)
	self.menuSaveROM = SaveControl(self.window)
end

function App:update(...)
	self.menuOpenROM:check(function(fn)
		self.romPath = path(fn)
		self.romCRC32 = crc32(assert(self.romPath:read()))
	end)
	self.menuOpenPatch:check(function(fn)
		self.patchPath = path(fn)
		self.patchCRC32 = crc32(assert(self.patchPath:read()))
	end)
	self.menuSaveROM:check(function(fn)
		assert(path(fn):write(self.patchedROM))
	end)

	App.super.update(self, ...)
end

function App:updateGUI()
	if ig.igButton'Choose ROM...' then
		self.menuOpenROM:show()
	end
	ig.igText('ROM path: '..(self.romPath or 'none'))
	ig.igText('ROM CRC32: '..(self.romCRC32 and bit.tohex(self.romCRC32) or 'none'))

	if ig.igButton'Choose patch...' then
		self.menuOpenPatch:show()
	end
	ig.igText('patch path: '..(self.patchPath or 'none'))
	ig.igText('patch CRC32: '..(self.patchCRC32 and bit.tohex(self.patchCRC32) or 'none'))

	if self.romPath and self.patchPath
	and ig.igButton'Go...'
	then
		self.goMsg = nil
		xpcall(function()
			self.patchedROM = bps(
				assert(self.romPath:read(), "failed to read data file "..tostring(self.romPath)),
				assert(self.patchPath:read(), "failed to read patch file "..tostring(self.patchPath))
			)
			self.menuSaveROM:show()
			self.goMsg = 'DONE'
			self.goColor = 0xff7fff7f
		end, function(err)
			self.goMsg = err..'\n'..debug.traceback()
			self.goColor = 0xff7f7fff
		end)
	end
	if self.goMsg then
		ig.igPushStyleColor_U32(ig.ImGuiCol_Text, self.goColor)
		ig.igText(self.goMsg)
		ig.igPopStyleColor(1)
	end
end

return App():run()
