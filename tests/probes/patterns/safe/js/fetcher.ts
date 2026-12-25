export function fetchThrough(input: string | URL | Request, options?: RequestInit): Promise<Response> {
  const raw = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
  return fetch(raw, options);
}

export function proxyHelp(): string {
  return "Use a full address (e.g., http://proxy:8080 or http://user:pass@proxy:8080)";
}
