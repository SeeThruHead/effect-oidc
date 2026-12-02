import { createRoot } from "react-dom/client"
import { App } from "./App.tsx"

const interaction = new URLSearchParams(location.hash.slice(1)).get("interaction") ?? ""

history.replaceState(null, "", location.pathname)

const place = document.querySelector("#app")

if (place !== null) createRoot(place).render(<App interaction={interaction} />)
