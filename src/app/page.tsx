import { Workbench } from "@/components/Workbench";
import { getPublicCapabilities } from "@/lib/config/env";
import { PRESET_STACKS } from "@/lib/presets/stacks";

export const dynamic = "force-dynamic";

export default function HomePage() {
  // Only secret-free capability flags cross to the client (booleans, modes, slug, model name).
  return <Workbench presets={PRESET_STACKS} initialCapabilities={getPublicCapabilities()} />;
}
