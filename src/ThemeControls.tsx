import { useLayoutEffect, useState } from "react";
import { Palette, Sun, Moon, Monitor } from "lucide-react";

const themes = [
  { id: "ultraviolet", label: "Ultraviolet" },
  { id: "astro", label: "Astro" },
  { id: "carbon", label: "Carbon" },
  { id: "emerald", label: "Emerald" },
  { id: "bloodmoon", label: "Bloodmoon" },
] as const;
const modes = [
  { id: "light", label: "Claro", icon: Sun },
  { id: "dark", label: "Oscuro", icon: Moon },
  { id: "system", label: "Sistema", icon: Monitor },
] as const;
type Theme = typeof themes[number]["id"];
type Mode = typeof modes[number]["id"];
const themeKey = "windozetrust.theme";
const modeKey = "windozetrust.colorMode";

function readPreference<T extends string>(key: string, allowed: readonly T[], fallback: T): T {
  try {
    const value = localStorage.getItem(key);
    return allowed.find(item => item === value) ?? fallback;
  } catch { return fallback; }
}
function savePreference(key: string, value: string) {
  try { localStorage.setItem(key, value); } catch { /* Session-only when storage is unavailable. */ }
}

export function ThemeControls() {
  const [theme, setTheme] = useState<Theme>(() => readPreference(themeKey, themes.map(t => t.id), "ultraviolet"));
  const [mode, setMode] = useState<Mode>(() => readPreference(modeKey, modes.map(m => m.id), "dark"));

  useLayoutEffect(() => {
    const root = document.documentElement;
    const media = window.matchMedia("(prefers-color-scheme: dark)");
    const apply = () => {
      root.dataset.theme = theme;
      root.dataset.mode = mode === "system" ? (media.matches ? "dark" : "light") : mode;
    };
    apply();
    savePreference(themeKey, theme);
    savePreference(modeKey, mode);
    if (mode === "system") media.addEventListener("change", apply);
    return () => media.removeEventListener("change", apply);
  }, [theme, mode]);

  return <div className="appearance">
    <div className="theme-picker" role="group" aria-label="Tema de color">
      <span className="theme-label"><Palette size={15} aria-hidden="true"/> Tema</span>
      {themes.map(t => <button type="button" key={t.id} className={"theme-swatch swatch-"+t.id}
        title={t.label} aria-label={t.label} aria-pressed={theme === t.id} onClick={() => setTheme(t.id)} />)}
    </div>
    <div className="mode-picker" role="group" aria-label="Modo de color">
      {modes.map(m => <button type="button" key={m.id} title={m.label} aria-label={m.label}
        aria-pressed={mode === m.id} onClick={() => setMode(m.id)}><m.icon size={16} aria-hidden="true"/></button>)}
    </div>
  </div>;
}
