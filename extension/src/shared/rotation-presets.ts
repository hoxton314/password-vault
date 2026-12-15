// Generator presets for a site whose rules the generator can't meet (rotation-agent §2.5; handoff
// "Generate": below_floor etc. → the presets, lead decision (b)): the panel stores one as the item's
// generator override (`rotation_set_generator_policy` / `rotationSetGeneratorPolicy`, the desktop's
// `SetGeneratorPolicy`), then generates again. The maps are data-model §3.2 GeneratorPolicy (the
// desktop IPC's GeneratorPolicyView, as core `rotation::policy_from_rules` writes them): `required`
// holds the character sets themselves (printable ASCII), not names. One place, so a wire change is
// one edit.

export type PresetId = "alphanumeric" | "max16";

/** A data-model §3.2 GeneratorPolicy map (PHASE6-IPC §3): only the keys a preset sets. */
export interface PresetPolicy {
  readonly required?: readonly string[];
  readonly allowed?: string | null;
  readonly min_length?: number;
  readonly max_length?: number;
  readonly max_consecutive?: number;
}

export interface Preset {
  readonly id: PresetId;
  readonly label: string;
  readonly policy: PresetPolicy;
}

const UPPER = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const LOWER = "abcdefghijklmnopqrstuvwxyz";
const DIGIT = "0123456789";

/** The PHASE6-IPC §3 maps, as listed there (core's tests build both). */
export const PRESETS: readonly Preset[] = [
  // core PasswordRules::alphanumeric(): upper + lower + digit, no symbols.
  { id: "alphanumeric", label: "Letters and digits only", policy: { required: [UPPER, LOWER, DIGIT] } },
  // The generator's default classes, at most 16 characters (the floor still applies: ≥ 12, ≥ 64 bits).
  { id: "max16", label: "At most 16 characters", policy: { max_length: 16 } },
];

export function isPresetId(v: unknown): v is PresetId {
  return PRESETS.some((p) => p.id === v);
}

export function presetPolicy(id: PresetId): PresetPolicy {
  return PRESETS.find((p) => p.id === id)!.policy;
}
