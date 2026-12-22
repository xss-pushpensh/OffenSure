"""Conservative patch guidance. Suggestions are review-only, never applied automatically."""
PATCH_RULES = {
    "CWE-121": {
        "description": "Validate input length before copying; use the destination capacity.",
        "diff": """-    strcpy(buf, input);
+    if (input == NULL || strlen(input) >= sizeof(buf)) return -1;
+    memcpy(buf, input, strlen(input) + 1);""",
    },
    "CWE-122": {
        "description": "Check allocation-size arithmetic before allocating and use size_t.",
        "diff": """-    uint32_t real = size + 16;
+    if ((size_t)size > SIZE_MAX - 16) return -1;
+    size_t real = (size_t)size + 16;
+    char *p = malloc(real);""",
    },
    "CWE-416": {
        "description": "No safe generic patch: redesign ownership/lifetime and remove every access after release.",
        "diff": None,
    },
    "CWE-476": {
        "description": "Validate nullable pointers at the API boundary before dereferencing.",
        "diff": """-    return *ptr;
+    if (ptr == NULL) return -1;
+    return *ptr;""",
    },
    "CWE-190": {
        "description": "Use checked arithmetic before computing sizes or offsets.",
        "diff": """-    size_t total = count * element_size;
+    if (element_size != 0 && count > SIZE_MAX / element_size) return -1;
+    size_t total = count * element_size;""",
    },
}

def suggest_patch(cwe: str) -> dict:
    rule = PATCH_RULES.get(cwe)
    if not rule:
        return {"cwe": cwe, "available": False, "description": "No reviewed guidance for this CWE."}
    return {"cwe": cwe, "available": rule["diff"] is not None,
            "description": rule["description"], "diff": rule["diff"],
            "review_required": True, "auto_apply": False}
