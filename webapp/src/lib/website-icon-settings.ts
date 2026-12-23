// deep1320: default off until bootstrap explicitly enables icons
// (server DISABLE_ICON_DOWNLOAD=0 opt-in).
let websiteIconsEnabled = false;

export function setWebsiteIconsEnabled(enabled: boolean): void {
  websiteIconsEnabled = enabled;
}

export function areWebsiteIconsEnabled(): boolean {
  return websiteIconsEnabled;
}
