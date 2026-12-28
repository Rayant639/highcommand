-- ============================================================================
-- HIGHCOMMAND - loader + panel (Rayfield)
-- (c) 2026 Rayant639 - all rights reserved.
-- Private use: license bound to the HWID in the whitelist, no expiry.
-- Copying, reselling or redistribution without authorization is forbidden.
-- Full terms: see the LICENSE file in the repository (proprietary, all rights reserved).
--
-- how to run:
--   loadstring(game:HttpGet("https://raw.githubusercontent.com/Rayant639/highcommand/main/loader.lua"))()
--
-- API for script callers (bridge / probes):
--   getgenv().HIGHCOMMAND_LOADER.start()   -> turn the bot on (fetches brain from repo)
--   getgenv().HIGHCOMMAND_LOADER.stop()    -> turn the bot off
--   getgenv().HIGHCOMMAND_LOADER.refresh() -> force a panel refresh now
--   getgenv().HIGHCOMMAND_LOADER.stats     -> { ticks, err, last } live updater health
-- ============================================================================

local REPO = "https://raw.githubusercontent.com/Rayant639/highcommand/main/"
local API_REPO = "https://api.github.com/repos/Rayant639/highcommand/contents/"
local BRAIN_URL = REPO .. "autoplay.lua"
local LOADER_VERSION = "1.5"

-- pinned SHA-256 of the protected brain artifact (autoplay.lua on main).
-- the brain is a custom-VM bytecode build, not plain Lua. update this hash
-- together with autoplay.lua on every brain build.
local BRAIN_SHA256 = "9759c9d38ef4cc25bdb726a386c08eb09eebf55e250e1a8c19863a693b702c2f"

-- permanent HWID whitelist (gethwid() from the executor). No expiry.
-- to add someone: add a line here and push loader.lua again.
local WHITELIST = {
  ["e2a3d9e84a0d1988629a5e231a79dd81c3ca92c5c36e9f86bd321ba6e1373876"] = "Rayant639",
}

local function notify(title, text)
  pcall(function()
    game:GetService("StarterGui"):SetCore("SendNotification", { Title = title, Text = text, Duration = 6 })
  end)
end

local HWID = nil
if type(gethwid) == "function" then
  local ok, v = pcall(gethwid)
  if ok and type(v) == "string" then HWID = v end
end
if not HWID or not WHITELIST[HWID] then
  warn("HIGHCOMMAND: HWID not in whitelist -> " .. tostring(HWID))
  notify("HIGHCOMMAND", "HWID not authorized, send it to Rayant639")
  return
end
local OWNER = WHITELIST[HWID]

-- ---------------------------------------------------------------------------
-- SHA-256 (pure Lua + bit32). used for the pinned brain hash and the
-- per-license watermark: wm = sha256("HIGHCOMMAND-WM|" .. HWID):sub(1, 16)
-- ---------------------------------------------------------------------------
local function sha256(msg)
  local band, bxor, bnot = bit32.band, bit32.bxor, bit32.bnot
  local rshift, lshift = bit32.rshift, bit32.lshift
  local function xor3(a, b, c) return bxor(bxor(a, b), c) end
  local function rotr(x, n) return bxor(rshift(x, n), lshift(x, 32 - n)) end
  local K = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
  }
  local h = {
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
  }
  local len = #msg
  local bitlen = len * 8
  local pad = 56 - ((len + 1) % 64)
  if pad < 0 then pad = pad + 64 end
  local m = msg .. string.char(128) .. string.rep(string.char(0), pad)
  local hi = math.floor(bitlen / 4294967296)
  local lo = bitlen % 4294967296
  local function u32(v)
    return string.char(
      math.floor(v / 16777216) % 256,
      math.floor(v / 65536) % 256,
      math.floor(v / 256) % 256,
      v % 256
    )
  end
  m = m .. u32(hi) .. u32(lo)
  local w = {}
  local pos = 1
  local slen = #m
  while pos <= slen do
    for i = 1, 16 do
      local a, b, c, d = string.byte(m, pos, pos + 3)
      w[i] = ((a * 16777216) + (b * 65536) + (c * 256) + d) % 4294967296
      pos = pos + 4
    end
    for i = 17, 64 do
      local x = w[i - 15]
      local y = w[i - 2]
      local s0 = xor3(rotr(x, 7), rotr(x, 18), rshift(x, 3))
      local s1 = xor3(rotr(y, 17), rotr(y, 19), rshift(y, 10))
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) % 4294967296
    end
    local a, b, c, d, e, f, g, hh = h[1], h[2], h[3], h[4], h[5], h[6], h[7], h[8]
    for i = 1, 64 do
      local S1 = xor3(rotr(e, 6), rotr(e, 11), rotr(e, 25))
      local ch = bxor(band(e, f), band(bnot(e), g))
      local t1 = (hh + S1 + ch + K[i] + w[i]) % 4294967296
      local S0 = xor3(rotr(a, 2), rotr(a, 13), rotr(a, 22))
      local maj = xor3(band(a, b), band(a, c), band(b, c))
      local t2 = (S0 + maj) % 4294967296
      hh = g
      g = f
      f = e
      e = (d + t1) % 4294967296
      d = c
      c = b
      b = a
      a = (t1 + t2) % 4294967296
    end
    h[1] = (h[1] + a) % 4294967296
    h[2] = (h[2] + b) % 4294967296
    h[3] = (h[3] + c) % 4294967296
    h[4] = (h[4] + d) % 4294967296
    h[5] = (h[5] + e) % 4294967296
    h[6] = (h[6] + f) % 4294967296
    h[7] = (h[7] + g) % 4294967296
    h[8] = (h[8] + hh) % 4294967296
  end
  local out = {}
  for i = 1, 8 do
    local v = h[i]
    out[i] = string.format("%04x%04x", math.floor(v / 65536), v % 65536)
  end
  return table.concat(out)
end

local WATERMARK = sha256("HIGHCOMMAND-WM|" .. HWID):sub(1, 16)

local function httpGet(url)
  local ok, body = pcall(function() return game:HttpGet(url) end)
  if ok and type(body) == "string" and #body > 0 then return body end
  if type(request) == "function" then
    local ok2, r = pcall(function() return request({ Url = url, Method = "GET" }) end)
    if ok2 and type(r) == "table" and type(r.Body) == "string" and #r.Body > 0 then return r.Body end
    if ok2 and type(r) == "string" and #r > 0 then return r end
  end
  return nil
end

-- repo file via the GitHub API first: the raw CDN can serve the old copy for
-- a minute or two after a push, the contents API is live. raw is the fallback.
local function repoGet(path)
  if type(request) == "function" then
    local ok, r = pcall(function()
      return request({
        Url = API_REPO .. path .. "?ref=main",
        Method = "GET",
        Headers = { ["Accept"] = "application/vnd.github.raw", ["User-Agent"] = "HIGHCOMMAND-loader" },
      })
    end)
    if ok and type(r) == "table" and r.StatusCode == 200 and type(r.Body) == "string" and #r.Body > 0 then
      return r.Body
    end
  end
  return httpGet(REPO .. path)
end

-- remote revoke list: license.json = { "kill": false, "revoked": [ "<hwid>", ... ] }
-- return true when allowed, false + reason when revoked/killed.
local function licenseAllowed()
  local body = repoGet("license.json")
  if type(body) ~= "string" or #body == 0 then return true end
  if body:find('"kill"%s*:%s*true') then return false, "kill switch active" end
  if body:find('"' .. HWID .. '"', 1, true) then return false, "HWID revoked" end
  return true
end

local function brainRunning()
  local h = getgenv().HIGHCOMMAND
  return (type(h) == "table" and h.running == true) or false
end

local function stopBrain()
  local h = getgenv().HIGHCOMMAND
  if type(h) == "table" and type(h.stop) == "function" then pcall(h.stop) end
end

local starting = false
local syncing = false
local startLog = {}

local function logStart(msg)
  startLog[#startLog + 1] = tostring(msg)
  if #startLog > 12 then table.remove(startLog, 1) end
end

local function failStart(reason, userMsg)
  logStart("FAIL " .. tostring(reason))
  warn("HIGHCOMMAND: " .. tostring(reason))
  notify("HIGHCOMMAND", userMsg or "bot start failed")
  return false
end

local function startBrain()
  if starting then return false end
  starting = true
  local okLic, whyLic = licenseAllowed()
  if not okLic then
    stopBrain()
    starting = false
    return failStart("license: " .. tostring(whyLic), "license revoked")
  end
  stopBrain()
  task.wait(0.15)
  local src = repoGet("autoplay.lua")
  if not src or #src < 2000 then
    starting = false
    return failStart("brain download failed (" .. tostring(src and #src or 0) .. " bytes)", "bot download failed, try again")
  end
  if not src:find("wm: " .. WATERMARK, 1, true) then
    starting = false
    return failStart("watermark mismatch (wm " .. WATERMARK .. ")", "integrity check failed")
  end
  local digest = sha256(src)
  if digest:lower() ~= BRAIN_SHA256:lower() then
    starting = false
    return failStart("sha256 mismatch: got " .. digest .. " want " .. BRAIN_SHA256, "integrity check failed")
  end
  logStart("ok sha256=" .. digest .. " bytes=" .. #src)
  local fn, lerr = loadstring(src)
  if not fn then
    starting = false
    return failStart("loadstring: " .. tostring(lerr), "syntax error in the bot")
  end
  local ok, res = pcall(fn)
  starting = false
  if not ok then
    return failStart("brain error: " .. tostring(res), "the bot crashed")
  end
  local ver = (type(res) == "table" and res.version) or "?"
  notify("HIGHCOMMAND", "autoplay on (v" .. tostring(ver) .. ")")
  return true
end

local raySrc = httpGet("https://sirius.menu/rayfield")
if not raySrc then
  warn("HIGHCOMMAND: Rayfield unreachable")
  notify("HIGHCOMMAND", "Rayfield unreachable, try again")
  return
end
local Rayfield = loadstring(raySrc)()

-- Rayfield parents its ScreenGui under gethui()/CoreGui. On Delta, background
-- threads (task.spawn / RunService callbacks) lack the 'Plugin' capability
-- there, so every label write threw "cannot access 'Instance'" and the panel
-- stayed frozen on its initial text. Move the ScreenGui to PlayerGui: normal
-- instance access from any thread, writes always succeed, and it survives
-- respawns with ResetOnSpawn=false.
do
  local Players = game:GetService("Players")
  local pg = Players.LocalPlayer and Players.LocalPlayer:FindFirstChild("PlayerGui")
  if pg then
    local found = nil
    local roots = {}
    pcall(function()
      local g = gethui()
      if typeof(g) == "Instance" then roots[#roots + 1] = g end
    end)
    pcall(function() roots[#roots + 1] = game:GetService("CoreGui") end)
    for _, root in ipairs(roots) do
      for _, ch in ipairs(root:GetChildren()) do
        if ch:IsA("ScreenGui") and ch.Name == "Rayfield" then found = ch end
      end
    end
    if found then
      for _, old in ipairs(pg:GetChildren()) do
        if old:IsA("ScreenGui") and old.Name == "Rayfield" and old ~= found then
          pcall(function() old:Destroy() end)
        end
      end
      pcall(function()
        found.ResetOnSpawn = false
        found.DisplayOrder = 2147483647
        found.Parent = pg
      end)
    end
  end
end

local Window = Rayfield:CreateWindow({
  Name = "HIGHCOMMAND",
  LoadingTitle = "HIGHCOMMAND",
  LoadingSubtitle = "control panel",
  ConfigurationSaving = { Enabled = false },
  KeySystem = false,
  ToggleUIKeybind = "K",
})

local Tab = Window:CreateTab("Autoplay", 4483362458)

Tab:CreateSection("Bot")

local statusLine = Tab:CreateLabel("bot off")
local countryLine = Tab:CreateLabel("no country")
local warLine = Tab:CreateLabel("idle")

local Toggle = Tab:CreateToggle({
  Name = "Autoplay",
  CurrentValue = brainRunning(),
  Flag = "autoplay",
  Callback = function(value)
    if syncing then return end
    if value then
      local ok = startBrain()
      if not ok and Toggle then
        syncing = true
        pcall(function() Toggle:Set(false) end)
        syncing = false
      end
    else
      stopBrain()
      notify("HIGHCOMMAND", "autoplay off")
    end
  end,
})

Tab:CreateSection("Commands")

Tab:CreateButton({
  Name = "Restart bot",
  Callback = function()
    local ok = startBrain()
    if ok and Toggle then
      syncing = true
      pcall(function() Toggle:Set(true) end)
      syncing = false
    end
  end,
})

Tab:CreateButton({
  Name = "Copy report to clipboard",
  Callback = function()
    local h = getgenv().HIGHCOMMAND
    if type(h) ~= "table" or type(h.report) ~= "function" then
      notify("HIGHCOMMAND", "no active bot")
      return
    end
    local ok, rep = pcall(h.report)
    if ok and type(rep) == "string" then
      if type(setclipboard) == "function" then
        pcall(setclipboard, rep)
        notify("HIGHCOMMAND", "report copied to clipboard")
      else
        notify("HIGHCOMMAND", "setclipboard not available")
      end
    end
  end,
})

Tab:CreateSection("Info")

Tab:CreateParagraph({
  Title = "HIGHCOMMAND loader v" .. LOADER_VERSION .. " - (c) 2026 Rayant639",
  Content = "Private license bound to the HWID (" .. tostring(OWNER) .. "), no expiry. Protected brain, SHA-256 verified, wm " .. WATERMARK .. ". Copying or redistribution forbidden. Press K to show or hide the panel.",
})

-- ---------------------------------------------------------------------------
-- live panel: ONE refresh function, driven by both a RunService.Heartbeat
-- connection and a task.spawn loop. Errors are recorded in stats.err instead
-- of vanishing inside a silent pcall; the panel can be refreshed manually
-- through HIGHCOMMAND_LOADER.refresh().
-- ---------------------------------------------------------------------------
local stats = { ticks = 0, err = nil, errCount = 0, last = 0, driver = "none" }

local function refreshUI()
  local h = getgenv().HIGHCOMMAND
  local active = brainRunning()
  -- keep the Autoplay switch visually in sync without firing the Callback
  if (not starting) and (not syncing) and Toggle and Toggle.CurrentValue ~= active then
    syncing = true
    pcall(function() Toggle:Set(active) end)
    syncing = false
  end
  if not active then
    if type(h) == "table" and type(h.status) == "function" then
      statusLine:Set("bot off")
    else
      statusLine:Set("bot off - turn on Autoplay")
    end
    countryLine:Set("no country")
    warLine:Set("idle")
    return
  end
  local okS, st = pcall(h.status)
  if not okS or type(st) ~= "table" then
    statusLine:Set("bot on (status unavailable)")
    return
  end
  statusLine:Set(string.format("%s | v%s | gen %s | tick %s",
    st.running and "running" or "stopped", tostring(h.version or "?"), tostring(st.gen or "?"), tostring(st.ticks or 0)))
  local cl = {}
  if st.country then cl[#cl + 1] = tostring(st.country) end
  if st.money then cl[#cl + 1] = "$" .. tostring(st.money) end
  if st.pp then cl[#cl + 1] = "PP " .. tostring(st.pp) end
  if st.manpower then cl[#cl + 1] = "mp " .. tostring(st.manpower) end
  if st.divisions then cl[#cl + 1] = "div " .. tostring(st.divisions) end
  if st.factories then cl[#cl + 1] = "fac " .. tostring(st.factories) end
  if st.winPct then cl[#cl + 1] = string.format("win %.1f%%", st.winPct * 100) end
  countryLine:Set(table.concat(cl, " | "))
  local wl = {}
  local en = st.enemies
  if type(en) == "table" and #en > 0 then
    wl[#wl + 1] = "war: " .. table.concat(en, ", ")
  else
    wl[#wl + 1] = "at peace"
  end
  local S = h.strategy
  if type(S) == "table" then
    wl[#wl + 1] = "stance: " .. tostring(S.stance or "?")
    if S.target then wl[#wl + 1] = "target: " .. tostring(S.target) end
  end
  warLine:Set(table.concat(wl, " | "))
end

local function safeRefresh(driver)
  local ok, err = xpcall(refreshUI, function(e)
    local tb = ""
    pcall(function()
      if debug and type(debug.traceback) == "function" then tb = tostring(debug.traceback()) end
    end)
    return tostring(e) .. " || " .. tb
  end)
  stats.ticks = stats.ticks + 1
  stats.last = os.clock()
  stats.driver = driver
  if not ok then
    stats.errCount = stats.errCount + 1
    stats.err = tostring(err)
  else
    stats.err = nil
  end
end

local conn = nil
do
  local okRS, RunService = pcall(function() return game:GetService("RunService") end)
  if okRS and RunService and typeof(RunService.Heartbeat) == "RBXScriptSignal" then
    local lastBeat = 0
    conn = RunService.Heartbeat:Connect(function()
      local t = os.clock()
      if t - lastBeat < 0.5 then return end
      lastBeat = t
      safeRefresh("heartbeat")
    end)
  end
end

task.spawn(function()
  while true do
    safeRefresh("task")
    task.wait(1)
  end
end)

-- expose references + health so the bridge can inspect the panel directly
local ui = { statusLine = statusLine, countryLine = countryLine, warLine = warLine }
local LD = {
  version = LOADER_VERSION,
  hwid = HWID,
  owner = OWNER,
  watermark = WATERMARK,
  brainSha256 = BRAIN_SHA256,
  sha256 = sha256,
  licenseAllowed = licenseAllowed,
  startLog = startLog,
  start = startBrain,
  stop = stopBrain,
  refresh = function() safeRefresh("manual") end,
  stats = stats,
  ui = ui,
  conn = conn,
  toggle = Toggle,
}
getgenv().HIGHCOMMAND_LOADER = LD

safeRefresh("init")
