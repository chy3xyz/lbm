-- Shared deterministic workload for cross-language comparison (LuaJIT).
-- Usage: luajit step.lua single | <iterations>
local function step(x)
  local y = (x * 48271 + 1) % 1000003
  if y % 7 == 0 then return y + 1 end
  return y
end

local arg = arg[1] or "single"
local x = 12345
if arg ~= "single" then
  local iterations = tonumber(arg)
  for _ = 1, iterations do
    x = step(x)
  end
else
  x = step(x)
end
print(string.format("%.0f", x))
