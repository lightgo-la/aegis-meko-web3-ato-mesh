export type GradientCategory = "all" | "frost" | "pastel" | "cyber" | "studio";
export type WallpaperPattern =
  | "none"
  | "dots"
  | "grid"
  | "diagonal"
  | "halo"
  | "waves";
export type CardSurfaceMode = "solid" | "glass" | "sheer";
export type GradientIntensity = "subtle" | "balanced" | "vivid";

export interface GradientPreset {
  id: string;
  index: number;
  name: string;
  category: Exclude<GradientCategory, "all">;
  subtitle: string;
  baseColor: string;
  gradientCss: string;
  previewStops: [string, string, string];
  accentHex: string;
}

export interface AppearanceSettings {
  gradientId: string;
  pattern: WallpaperPattern;
  intensity: GradientIntensity;
  cardSurface: CardSurfaceMode;
  customWallpaperUrl: string;
  wallpaperOpacity: number;
}

export const APPEARANCE_STORAGE_KEY = "aegis_meko_appearance_v1";

export const DEFAULT_APPEARANCE: AppearanceSettings = {
  gradientId: "grad-01-aegis-frost",
  pattern: "none",
  intensity: "balanced",
  cardSurface: "glass",
  customWallpaperUrl: "",
  wallpaperOpacity: 28,
};

export const GRADIENT_PRESETS: GradientPreset[] = [
  {
    id: "grad-01-aegis-frost",
    index: 1,
    name: "Aegis Frost",
    category: "frost",
    subtitle: "Indigo & Sky Horizon",
    baseColor: "#f8fafc",
    gradientCss:
      "radial-gradient(at 10% 0%, rgba(99, 102, 241, 0.14) 0px, transparent 52%), radial-gradient(at 90% 5%, rgba(14, 165, 233, 0.14) 0px, transparent 48%), linear-gradient(135deg, #f8fafc 0%, #eef2ff 52%, #f0f9ff 100%)",
    previewStops: ["#eef2ff", "#6366f1", "#38bdf8"],
    accentHex: "#4f46e5",
  },
  {
    id: "grad-02-glacier-breeze",
    index: 2,
    name: "Glacier Breeze",
    category: "frost",
    subtitle: "Crisp Cyan Ice Wash",
    baseColor: "#f4fbfd",
    gradientCss:
      "radial-gradient(at 18% 12%, rgba(6, 182, 212, 0.16) 0px, transparent 50%), linear-gradient(145deg, #f0fdfa 0%, #ecfeff 45%, #e0f2fe 100%)",
    previewStops: ["#ecfeff", "#22d3ee", "#0284c7"],
    accentHex: "#0891b2",
  },
  {
    id: "grad-03-alabaster-silk",
    index: 3,
    name: "Alabaster Silk",
    category: "frost",
    subtitle: "Warm Pearl & Ivory",
    baseColor: "#fafaf9",
    gradientCss:
      "radial-gradient(at 80% 10%, rgba(214, 211, 209, 0.35) 0px, transparent 55%), linear-gradient(135deg, #ffffff 0%, #f5f5f4 55%, #e7e5e4 100%)",
    previewStops: ["#ffffff", "#e7e5e4", "#a8a29e"],
    accentHex: "#57534e",
  },
  {
    id: "grad-04-mint-meadow",
    index: 4,
    name: "Mint Meadow",
    category: "frost",
    subtitle: "Emerald & Sage Dew",
    baseColor: "#f3fbf7",
    gradientCss:
      "radial-gradient(at 15% 10%, rgba(16, 185, 129, 0.15) 0px, transparent 52%), linear-gradient(140deg, #ecfdf5 0%, #f0fdf4 50%, #ccfbf1 100%)",
    previewStops: ["#ecfdf5", "#34d399", "#0d9488"],
    accentHex: "#059669",
  },
  {
    id: "grad-05-lavender-cloud",
    index: 5,
    name: "Lavender Cloud",
    category: "frost",
    subtitle: "Soft Lilac Studio",
    baseColor: "#f7f5ff",
    gradientCss:
      "radial-gradient(at 85% 8%, rgba(167, 139, 250, 0.18) 0px, transparent 52%), linear-gradient(135deg, #faf5ff 0%, #f3e8ff 50%, #eef2ff 100%)",
    previewStops: ["#faf5ff", "#c084fc", "#818cf8"],
    accentHex: "#7c3aed",
  },
  {
    id: "grad-06-peach-horizon",
    index: 6,
    name: "Peach Horizon",
    category: "pastel",
    subtitle: "Apricot Sunrise Sheen",
    baseColor: "#fff8f3",
    gradientCss:
      "radial-gradient(at 15% 8%, rgba(251, 146, 60, 0.16) 0px, transparent 50%), linear-gradient(135deg, #fff7ed 0%, #ffedd5 45%, #fce7f3 100%)",
    previewStops: ["#fff7ed", "#fdba74", "#f9a8d4"],
    accentHex: "#ea580c",
  },
  {
    id: "grad-07-sakura-mist",
    index: 7,
    name: "Sakura Mist",
    category: "pastel",
    subtitle: "Blush Petal & Cream",
    baseColor: "#fff5f8",
    gradientCss:
      "radial-gradient(at 85% 15%, rgba(244, 114, 182, 0.17) 0px, transparent 52%), linear-gradient(140deg, #fff1f2 0%, #fce7f3 52%, #fef9c3 100%)",
    previewStops: ["#fff1f2", "#f472b6", "#fde047"],
    accentHex: "#db2777",
  },
  {
    id: "grad-08-lemon-sorbet",
    index: 8,
    name: "Lemon Sorbet",
    category: "pastel",
    subtitle: "Citrus & Soft Pistachio",
    baseColor: "#fefdf3",
    gradientCss:
      "radial-gradient(at 12% 10%, rgba(250, 204, 21, 0.18) 0px, transparent 48%), linear-gradient(135deg, #fefce8 0%, #ecfccb 52%, #e0f2fe 100%)",
    previewStops: ["#fefce8", "#bef264", "#7dd3fc"],
    accentHex: "#65a30d",
  },
  {
    id: "grad-09-rose-quartz",
    index: 9,
    name: "Rose Quartz",
    category: "pastel",
    subtitle: "Iridescent Rose & Indigo",
    baseColor: "#fdf4f8",
    gradientCss:
      "radial-gradient(at 20% 10%, rgba(244, 63, 94, 0.13) 0px, transparent 48%), radial-gradient(at 85% 80%, rgba(99, 102, 241, 0.12) 0px, transparent 50%), linear-gradient(135deg, #fff1f2 0%, #fdf2f8 50%, #eef2ff 100%)",
    previewStops: ["#ffe4e6", "#fb7185", "#818cf8"],
    accentHex: "#e11d48",
  },
  {
    id: "grad-10-champagne-aura",
    index: 10,
    name: "Champagne Aura",
    category: "pastel",
    subtitle: "Warm Sandstone Glow",
    baseColor: "#fdfaf3",
    gradientCss:
      "radial-gradient(at 80% 5%, rgba(245, 158, 11, 0.16) 0px, transparent 52%), linear-gradient(135deg, #fffbeb 0%, #fef3c7 48%, #f5f5f4 100%)",
    previewStops: ["#fffbeb", "#fcd34d", "#d6d3d1"],
    accentHex: "#d97706",
  },
  {
    id: "grad-11-cobalt-prism",
    index: 11,
    name: "Cobalt Prism",
    category: "cyber",
    subtitle: "Electric Royal Blue & Cyan",
    baseColor: "#eef6ff",
    gradientCss:
      "radial-gradient(at 10% 0%, rgba(37, 99, 235, 0.22) 0px, transparent 50%), radial-gradient(at 92% 90%, rgba(6, 182, 212, 0.22) 0px, transparent 52%), linear-gradient(135deg, #eff6ff 0%, #dbeafe 45%, #cffafe 100%)",
    previewStops: ["#dbeafe", "#3b82f6", "#06b6d4"],
    accentHex: "#2563eb",
  },
  {
    id: "grad-12-aurora-mesh",
    index: 12,
    name: "Aurora Mesh",
    category: "cyber",
    subtitle: "Polar Teal, Lime & Violet",
    baseColor: "#eefcf9",
    gradientCss:
      "radial-gradient(at 14% 12%, rgba(20, 184, 166, 0.24) 0px, transparent 50%), radial-gradient(at 88% 12%, rgba(139, 92, 246, 0.2) 0px, transparent 50%), linear-gradient(135deg, #f0fdfa 0%, #ccfbf1 45%, #ede9fe 100%)",
    previewStops: ["#99f6e4", "#2dd4bf", "#a78bfa"],
    accentHex: "#0f766e",
  },
  {
    id: "grad-13-cyber-grape",
    index: 13,
    name: "Cyber Grape",
    category: "cyber",
    subtitle: "Orchid, Fuchsia & Indigo",
    baseColor: "#f5f0ff",
    gradientCss:
      "radial-gradient(at 15% 10%, rgba(192, 38, 211, 0.18) 0px, transparent 50%), radial-gradient(at 85% 85%, rgba(79, 70, 229, 0.2) 0px, transparent 52%), linear-gradient(135deg, #fae8ff 0%, #ede9fe 52%, #e0e7ff 100%)",
    previewStops: ["#f5d0fe", "#c026d3", "#6366f1"],
    accentHex: "#9333ea",
  },
  {
    id: "grad-14-sunset-mirage",
    index: 14,
    name: "Sunset Mirage",
    category: "cyber",
    subtitle: "Tangerine to Coral Plum",
    baseColor: "#fff4ed",
    gradientCss:
      "radial-gradient(at 10% 8%, rgba(249, 115, 22, 0.22) 0px, transparent 48%), radial-gradient(at 90% 90%, rgba(236, 72, 153, 0.2) 0px, transparent 50%), linear-gradient(135deg, #ffedd5 0%, #fecdd3 52%, #f5d0fe 100%)",
    previewStops: ["#fed7aa", "#fb7185", "#e879f9"],
    accentHex: "#ea580c",
  },
  {
    id: "grad-15-oceanic-depth",
    index: 15,
    name: "Oceanic Depth",
    category: "cyber",
    subtitle: "Pacific Aqua & Sky",
    baseColor: "#edf9ff",
    gradientCss:
      "radial-gradient(at 80% 5%, rgba(2, 132, 199, 0.22) 0px, transparent 52%), linear-gradient(150deg, #e0f2fe 0%, #bae6fd 45%, #a5f3fc 100%)",
    previewStops: ["#bae6fd", "#0ea5e9", "#22d3ee"],
    accentHex: "#0284c7",
  },
  {
    id: "grad-16-swiss-paper",
    index: 16,
    name: "Swiss Paper",
    category: "studio",
    subtitle: "Platinum Minimalist Neutral",
    baseColor: "#f8fafc",
    gradientCss:
      "linear-gradient(160deg, #ffffff 0%, #f1f5f9 55%, #e2e8f0 100%)",
    previewStops: ["#ffffff", "#e2e8f0", "#cbd5e1"],
    accentHex: "#334155",
  },
  {
    id: "grad-17-nordic-birch",
    index: 17,
    name: "Nordic Birch",
    category: "studio",
    subtitle: "Eucalyptus & Slate Fog",
    baseColor: "#f3f6f5",
    gradientCss:
      "radial-gradient(at 20% 0%, rgba(16, 185, 129, 0.1) 0px, transparent 50%), linear-gradient(135deg, #f8fafc 0%, #ecfdf5 48%, #e2e8f0 100%)",
    previewStops: ["#f8fafc", "#a7f3d0", "#cbd5e1"],
    accentHex: "#475569",
  },
  {
    id: "grad-18-dusk-horizon",
    index: 18,
    name: "Dusk Horizon",
    category: "studio",
    subtitle: "Periwinkle Twilight Mist",
    baseColor: "#f1f4fb",
    gradientCss:
      "radial-gradient(at 15% 0%, rgba(99, 102, 241, 0.18) 0px, transparent 50%), radial-gradient(at 85% 95%, rgba(244, 114, 182, 0.14) 0px, transparent 52%), linear-gradient(145deg, #e0e7ff 0%, #f1f5f9 52%, #fce7f3 100%)",
    previewStops: ["#c7d2fe", "#e2e8f0", "#fbcfe8"],
    accentHex: "#4338ca",
  },
  {
    id: "grad-19-emerald-matrix",
    index: 19,
    name: "Emerald Matrix",
    category: "studio",
    subtitle: "Defense Grid Jade Wash",
    baseColor: "#eefaf5",
    gradientCss:
      "radial-gradient(at 12% 10%, rgba(5, 150, 105, 0.18) 0px, transparent 48%), radial-gradient(at 88% 88%, rgba(14, 165, 233, 0.14) 0px, transparent 52%), linear-gradient(135deg, #dcfce7 0%, #ecfdf5 50%, #e0f2fe 100%)",
    previewStops: ["#bbf7d0", "#34d399", "#7dd3fc"],
    accentHex: "#047857",
  },
  {
    id: "grad-20-solar-flare",
    index: 20,
    name: "Solar Flare",
    category: "studio",
    subtitle: "Warm Honey & Crimson Glow",
    baseColor: "#fff8f1",
    gradientCss:
      "radial-gradient(at 85% 10%, rgba(245, 158, 11, 0.22) 0px, transparent 52%), radial-gradient(at 15% 85%, rgba(244, 63, 94, 0.14) 0px, transparent 50%), linear-gradient(135deg, #fef3c7 0%, #ffedd5 50%, #ffe4e6 100%)",
    previewStops: ["#fde68a", "#fdba74", "#fda4af"],
    accentHex: "#b45309",
  },
];

export const WALLPAPER_PATTERNS: {
  id: WallpaperPattern;
  label: string;
  desc: string;
}[] = [
  { id: "none", label: "Pure Smooth", desc: "Clean multi-stop gradient only" },
  { id: "dots", label: "Tactical Dots", desc: "Fine 18px telemetry matrix" },
  { id: "grid", label: "SOC Blueprint", desc: "Crisp architectural grid lines" },
  { id: "diagonal", label: "Security Weave", desc: "Subtle 45-deg hairline weave" },
  { id: "halo", label: "Pulse Halo", desc: "Concentric radar defense rings" },
  { id: "waves", label: "Contour Silk", desc: "Layered diagonal prism sheen" },
];

const PRESET_BY_ID = new Map<string, GradientPreset>(
  GRADIENT_PRESETS.map((g) => [g.id, g])
);

export function getPresetById(id: string): GradientPreset {
  return PRESET_BY_ID.get(id) || GRADIENT_PRESETS[0];
}

function sanitizeImageUrl(raw: string): string | null {
  const trimmed = String(raw || "").trim();
  if (!trimmed) return null;
  if (
    trimmed.startsWith("https://") ||
    trimmed.startsWith("http://") ||
    trimmed.startsWith("data:image/")
  ) {
    return trimmed.replace(/["'()\\\n\r]/g, "");
  }
  return null;
}

function patternLayerCss(pattern: WallpaperPattern): string | null {
  switch (pattern) {
    case "dots":
      return "radial-gradient(rgba(15, 23, 42, 0.085) 1px, transparent 1px)";
    case "grid":
      return "linear-gradient(to right, rgba(79, 70, 229, 0.055) 1px, transparent 1px), linear-gradient(to bottom, rgba(79, 70, 229, 0.055) 1px, transparent 1px)";
    case "diagonal":
      return "repeating-linear-gradient(-45deg, rgba(15, 23, 42, 0.03) 0px, rgba(15, 23, 42, 0.03) 1px, transparent 1px, transparent 12px)";
    case "halo":
      return "repeating-radial-gradient(circle at 50% 0%, transparent 0px, transparent 78px, rgba(79, 70, 229, 0.045) 79px, transparent 80px)";
    case "waves":
      return "linear-gradient(115deg, rgba(255, 255, 255, 0.52) 0%, rgba(255, 255, 255, 0) 45%, rgba(255, 255, 255, 0.35) 100%)";
    default:
      return null;
  }
}

function intensityWashAlpha(intensity: GradientIntensity): number {
  switch (intensity) {
    case "subtle":
      return 0.55;
    case "vivid":
      return 0;
    default:
      return 0.22;
  }
}

function countCssBackgroundLayers(css: string): number {
  let depth = 0;
  let count = 1;
  for (let i = 0; i < css.length; i++) {
    const ch = css[i];
    if (ch === "(") depth += 1;
    else if (ch === ")" && depth > 0) depth -= 1;
    else if (ch === "," && depth === 0) count += 1;
  }
  return Math.max(1, count);
}

export interface ComputedBackgroundStyle {
  backgroundColor: string;
  backgroundImage: string;
  backgroundSize: string;
  backgroundAttachment: string;
}

export function buildAppearanceBackgroundStyle(
  settings: AppearanceSettings
): ComputedBackgroundStyle {
  const preset = getPresetById(settings.gradientId);
  const layers: string[] = [];
  const sizes: string[] = [];

  const safeCustomUrl = sanitizeImageUrl(settings.customWallpaperUrl);
  if (safeCustomUrl) {
    const rawOpacity = Number.isFinite(settings.wallpaperOpacity)
      ? settings.wallpaperOpacity
      : 28;
    const wash = Math.max(0.1, Math.min(0.92, 1 - rawOpacity / 100));
    layers.push(
      `linear-gradient(rgba(255, 255, 255, ${wash.toFixed(2)}), rgba(248, 250, 252, ${wash.toFixed(2)}))`
    );
    sizes.push("auto");
    layers.push(`url("${safeCustomUrl}")`);
    sizes.push("cover");
  } else {
    const washAlpha = intensityWashAlpha(settings.intensity);
    if (washAlpha > 0) {
      layers.push(
        `linear-gradient(rgba(255, 255, 255, ${washAlpha}), rgba(255, 255, 255, ${washAlpha}))`
      );
      sizes.push("auto");
    }
    const pat = patternLayerCss(settings.pattern);
    if (pat) {
      layers.push(pat);
      if (settings.pattern === "dots") {
        sizes.push("18px 18px");
      } else if (settings.pattern === "grid") {
        sizes.push("28px 28px, 28px 28px");
      } else {
        sizes.push("auto");
      }
    }
    layers.push(preset.gradientCss);
    const gradientLayerCount = countCssBackgroundLayers(preset.gradientCss);
    for (let i = 0; i < gradientLayerCount; i++) {
      sizes.push("auto");
    }
  }

  return {
    backgroundColor: preset.baseColor,
    backgroundImage: layers.join(", "),
    backgroundSize: sizes.join(", "),
    backgroundAttachment: "fixed",
  };
}

export function cardSurfaceAlpha(mode: CardSurfaceMode): string {
  switch (mode) {
    case "solid":
      return "1";
    case "sheer":
      return "0.66";
    default:
      return "0.84";
  }
}
