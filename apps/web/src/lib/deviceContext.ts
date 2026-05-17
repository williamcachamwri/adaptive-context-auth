export function getClientContext() {
  return {
    user_agent: navigator.userAgent,
    platform: navigator.platform,
    timezone: Intl.DateTimeFormat().resolvedOptions().timeZone,
    screen: `${window.screen.width}x${window.screen.height}`
  };
}

export function suggestDeviceName(): string {
  const browser = navigator.userAgent.includes("Chrome")
    ? "Chrome"
    : navigator.userAgent.includes("Firefox")
      ? "Firefox"
      : navigator.userAgent.includes("Safari")
        ? "Safari"
        : "Browser";
  return `${browser} on ${navigator.platform}`;
}
