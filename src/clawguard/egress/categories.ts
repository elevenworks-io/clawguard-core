export type EgressCategory = {
  name: string;
  description: string;
  domains: string[];
};

export const EGRESS_CATEGORIES: Record<string, EgressCategory> = {
  llm_providers: {
    name: "LLM Providers",
    description: "AI model API endpoints",
    domains: [
      "api.anthropic.com",
      "api.openai.com",
      "generativelanguage.googleapis.com",
      "api.mistral.ai",
      "api.groq.com",
      "api.together.xyz",
      "api.deepseek.com",
      "api.cohere.com",
      "api.x.ai",
      "*.openpipe.ai",
    ],
  },
  package_registries: {
    name: "Package Registries",
    description: "Language package managers",
    domains: ["registry.npmjs.org", "pypi.org", "rubygems.org", "crates.io", "pkg.go.dev"],
  },
  search_engines: {
    name: "Search Engines",
    description: "Web search APIs",
    domains: [
      "www.google.com",
      "www.bing.com",
      "duckduckgo.com",
      "html.duckduckgo.com",
      "api.search.brave.com",
      "api.tavily.com",
    ],
  },
  tools: {
    name: "Tools & Services",
    description: "External tool APIs used by the agent",
    domains: ["api.firecrawl.dev", "r.jina.ai", "s.jina.ai"],
  },
};

export function resolveActiveAllowlist(
  activeCategories: string[],
  customDomains: string[],
): string[] {
  const domainSet = new Set<string>();

  for (const categoryName of activeCategories) {
    const category = EGRESS_CATEGORIES[categoryName];
    if (category) {
      for (const domain of category.domains) {
        domainSet.add(domain);
      }
    }
  }

  for (const domain of customDomains) {
    domainSet.add(domain);
  }

  return Array.from(domainSet);
}
