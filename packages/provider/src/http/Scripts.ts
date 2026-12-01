export type InlineScript = { readonly code: string; readonly source: string }

export const submit: InlineScript = {
  code: "document.forms[0].submit()",
  source: "'sha256-ePniVEkSivX/c7XWBGafqh8tSpiRrKiqYeqbG7N1TOE='",
}

export const leaveOnceLoaded: InlineScript = {
  code: 'addEventListener("load",function(){location.replace(document.getElementById("continue").href)})',
  source: "'sha256-+jHhzaXBJUikPjTti5q2FNKonqHWbsFvQB4VW8j+j9Y='",
}
