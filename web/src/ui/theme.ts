export type Theme = "system" | "light" | "dark";

/** A cookie rather than storage, so the first byte of the page already has the right theme. */
export const THEME_COOKIE = "sentinel-theme";

export const themeOf = (value: string | undefined): Theme => (value === "light" || value === "dark" ? value : "system");
