/*
 * Default Local YARA Rule Library (AMT Rule-Based File Scanner)
 * -------------------------------------------------------------
 * This file is automatically bound as the default rule source when
 * the application starts.
 *
 * How to add a new rule:
 *   1. Append a new `rule YourRuleName { ... }` block at the bottom.
 *   2. Save this file.
 *   3. Click "Reload" in the app (or restart / start a new scan) —
 *      the scanner will automatically detect the new rule and update
 *      the recorded Rule SHA-256 hash.
 *
 * Security Policy:
 *   - Local, human-reviewed rules only (no automatic internet updates).
 *   - External `include` directives are disabled (includes=False).
 */

rule CourseDemo : demo harmless_marker
{
    meta:
        description = "Detects the harmless COURSE_DEMO_MARKER string for coursework and UI verification."
        author = "AMT Course Demo"
        severity = "informational"

    strings:
        $marker = "COURSE_DEMO_MARKER" ascii

    condition:
        $marker
}

rule SuspiciousScriptPatternDemo : demo script_indicator
{
    meta:
        description = "Synthetic placeholder rule illustrating multi-match evidence display."
        author = "AMT Course Demo"
        severity = "informational"

    strings:
        $cmd_stub = "DEMO_ENCODED_BLOCK_PLACEHOLDER" ascii

    condition:
        $cmd_stub
}
