// Finding types: the fixed list findings are recorded with (report_finding) and counted by in the
// consolidated report, the families that group them, and the deterministic mapping of older records
// (the 13 earlier types, free-form categories, and CWE ids). See docs/DESIGN.md §17.6 and §17.11.
// This file has no imports: the web UI bundles it for the type names.

/** The 13 types of earlier versions, now the families the types are counted under. */
export const FINDING_FAMILIES = [
	"authentication",
	"session",
	"access-control",
	"injection",
	"cross-site",
	"memory-safety",
	"cryptography",
	"data-exposure",
	"configuration",
	"supply-chain",
	"business-logic",
	"availability",
	"other",
] as const;
export type FindingFamily = (typeof FINDING_FAMILIES)[number];

/** Types in family order. Ids differ from family ids, except other. */
export const FINDING_TYPES = [
	"authentication-bypass",
	"weak-authentication",
	"session-management",
	"idor",
	"broken-access-control",
	"privilege-escalation",
	"insecure-ipc",
	"ssrf",
	"ssti",
	"command-injection",
	"database-injection",
	"path-traversal",
	"xxe",
	"remote-code-execution",
	"xss",
	"client-side",
	"integer-overflow",
	"buffer-overflow",
	"out-of-bounds-read",
	"use-after-free",
	"type-confusion",
	"format-string",
	"memory-corruption",
	"weak-cryptography",
	"insecure-transport",
	"exposed-credentials",
	"insecure-data-storage",
	"data-leakage",
	"security-misconfiguration",
	"vulnerable-dependency",
	"untrusted-code-loading",
	"race-condition",
	"business-logic-flaw",
	"denial-of-service",
	"other",
] as const;
export type FindingType = (typeof FINDING_TYPES)[number];

export const TYPE_FAMILY: Record<FindingType, FindingFamily> = {
	"authentication-bypass": "authentication",
	"weak-authentication": "authentication",
	"session-management": "session",
	idor: "access-control",
	"broken-access-control": "access-control",
	"privilege-escalation": "access-control",
	"insecure-ipc": "access-control",
	ssrf: "injection",
	ssti: "injection",
	"command-injection": "injection",
	"database-injection": "injection",
	"path-traversal": "injection",
	xxe: "injection",
	"remote-code-execution": "injection",
	xss: "cross-site",
	"client-side": "cross-site",
	"integer-overflow": "memory-safety",
	"buffer-overflow": "memory-safety",
	"out-of-bounds-read": "memory-safety",
	"use-after-free": "memory-safety",
	"type-confusion": "memory-safety",
	"format-string": "memory-safety",
	"memory-corruption": "memory-safety",
	"weak-cryptography": "cryptography",
	"insecure-transport": "cryptography",
	"exposed-credentials": "data-exposure",
	"insecure-data-storage": "data-exposure",
	"data-leakage": "data-exposure",
	"security-misconfiguration": "configuration",
	"vulnerable-dependency": "supply-chain",
	"untrusted-code-loading": "supply-chain",
	"race-condition": "business-logic",
	"business-logic-flaw": "business-logic",
	"denial-of-service": "availability",
	other: "other",
};

/** The general type of a family: chosen only when no specific type of the family names the defect. */
export const GENERAL_TYPES: Partial<Record<FindingFamily, FindingType>> = {
	authentication: "authentication-bypass",
	"access-control": "broken-access-control",
	"cross-site": "client-side",
	"memory-safety": "memory-corruption",
	"data-exposure": "data-leakage",
	"business-logic": "business-logic-flaw",
};

/** Types named after a result: chosen only when no type names the cause. */
export const RESULT_TYPES: readonly FindingType[] = ["privilege-escalation", "remote-code-execution", "memory-corruption", "data-leakage", "denial-of-service"];

const LOW_PRIORITY = new Set<FindingType>([...(Object.values(GENERAL_TYPES) as FindingType[]), ...RESULT_TYPES]);

/**
 * Families that earlier versions counted a type under, besides its own: the old selection rule put
 * hard-coded passwords under authentication and hard-coded keys under cryptography, for example.
 * A record from those versions whose family is one of these still agrees with the CWE's type.
 */
const LEGACY_FAMILIES: Partial<Record<FindingType, FindingFamily[]>> = {
	"exposed-credentials": ["authentication", "cryptography"],
	"insecure-transport": ["authentication"],
	"insecure-data-storage": ["cryptography"],
	"insecure-ipc": ["data-exposure"],
	"client-side": ["injection"],
};

export const FAMILY_LABELS: Record<"ko" | "en", Record<FindingFamily, string>> = {
	ko: {
		authentication: "인증",
		session: "세션 관리",
		"access-control": "접근 통제",
		injection: "인젝션",
		"cross-site": "크로스 사이트",
		"memory-safety": "메모리 안전성",
		cryptography: "암호화",
		"data-exposure": "정보 노출",
		configuration: "설정",
		"supply-chain": "공급망",
		"business-logic": "비즈니스 로직",
		availability: "가용성",
		other: "기타",
	},
	en: {
		authentication: "Authentication",
		session: "Session management",
		"access-control": "Access control",
		injection: "Injection",
		"cross-site": "Cross-site issues",
		"memory-safety": "Memory safety",
		cryptography: "Cryptography",
		"data-exposure": "Information exposure",
		configuration: "Configuration",
		"supply-chain": "Supply chain",
		"business-logic": "Business logic",
		availability: "Availability",
		other: "Other",
	},
};

export const TYPE_LABELS: Record<"ko" | "en", Record<FindingType, string>> = {
	ko: {
		"authentication-bypass": "인증 우회",
		"weak-authentication": "취약한 인증",
		"session-management": "세션 관리 결함",
		idor: "IDOR",
		"broken-access-control": "접근 통제 결함",
		"privilege-escalation": "권한 상승",
		"insecure-ipc": "안전하지 않은 IPC",
		ssrf: "SSRF",
		ssti: "SSTI",
		"command-injection": "명령어 인젝션",
		"database-injection": "데이터베이스 인젝션",
		"path-traversal": "경로 순회",
		xxe: "XXE",
		"remote-code-execution": "원격 코드 실행",
		xss: "XSS",
		"client-side": "클라이언트 측 취약점",
		"integer-overflow": "정수 오버플로",
		"buffer-overflow": "버퍼 오버플로",
		"out-of-bounds-read": "범위 밖 읽기",
		"use-after-free": "Use After Free",
		"type-confusion": "타입 혼동",
		"format-string": "포맷 스트링",
		"memory-corruption": "메모리 손상",
		"weak-cryptography": "취약한 암호화",
		"insecure-transport": "안전하지 않은 전송",
		"exposed-credentials": "자격 증명 노출",
		"insecure-data-storage": "안전하지 않은 데이터 저장",
		"data-leakage": "정보 유출",
		"security-misconfiguration": "보안 설정 오류",
		"vulnerable-dependency": "취약한 의존성",
		"untrusted-code-loading": "검증 없는 코드 로드",
		"race-condition": "경쟁 조건",
		"business-logic-flaw": "비즈니스 로직 결함",
		"denial-of-service": "서비스 거부",
		other: "기타",
	},
	en: {
		"authentication-bypass": "Authentication Bypass",
		"weak-authentication": "Weak Authentication",
		"session-management": "Session Management Flaw",
		idor: "IDOR",
		"broken-access-control": "Broken Access Control",
		"privilege-escalation": "Privilege Escalation",
		"insecure-ipc": "Insecure IPC",
		ssrf: "SSRF",
		ssti: "SSTI",
		"command-injection": "Command Injection",
		"database-injection": "Database Injection",
		"path-traversal": "Path Traversal",
		xxe: "XXE",
		"remote-code-execution": "Remote Code Execution",
		xss: "XSS",
		"client-side": "Client Side Vulnerability",
		"integer-overflow": "Integer Overflow",
		"buffer-overflow": "Buffer Overflow",
		"out-of-bounds-read": "Out-of-Bounds Read",
		"use-after-free": "Use After Free",
		"type-confusion": "Type Confusion",
		"format-string": "Format String",
		"memory-corruption": "Memory Corruption",
		"weak-cryptography": "Weak Cryptography",
		"insecure-transport": "Insecure Transport",
		"exposed-credentials": "Exposed Credentials",
		"insecure-data-storage": "Insecure Data Storage",
		"data-leakage": "Data Leakage",
		"security-misconfiguration": "Security Misconfiguration",
		"vulnerable-dependency": "Vulnerable Dependency",
		"untrusted-code-loading": "Untrusted Code Loading",
		"race-condition": "Race Condition",
		"business-logic-flaw": "Business Logic Flaw",
		"denial-of-service": "Denial of Service",
		other: "Other",
	},
};

/** One line per type: what the defect is. Written for the worker that picks the type. */
export const TYPE_DEFINITIONS: Record<FindingType, string> = {
	"authentication-bypass": "a request passes without proving identity: missing authentication on a function, an alternate path, spoofing, replay, a flawed authentication check",
	"weak-authentication": "authentication exists but resists guessing poorly: no attempt limits on login, weak password rules, default credentials, flawed password reset or MFA",
	"session-management": "session tokens and cookies: fixation, forgeable or predictable session tokens, missing expiry or invalidation, missing cookie attributes",
	idor: "changing an object identifier (id, key, file name) reaches another user's object because ownership is not checked",
	"broken-access-control": "a function or role check is missing or wrong, mass assignment, files reachable by direct request",
	"privilege-escalation": "a user or process gains higher privileges: unnecessary privileges, wrong file or default permissions, privilege management flaws",
	"insecure-ipc": "exported mobile components, intents, deep links, broadcast receivers, WebView JavaScript bridges, exposed dangerous methods",
	ssrf: "the server sends a request to a destination the attacker controls",
	ssti: "input is evaluated by a server-side template engine",
	"command-injection": "input reaches an OS command or its arguments",
	"database-injection": "input changes a query: SQL, NoSQL, LDAP, XPath",
	"path-traversal": "input reaches a file path: traversal, local or remote file inclusion, arbitrary file read or write",
	xxe: "an XML parser resolves external entities",
	"remote-code-execution": "code runs by another route: eval and code injection, unsafe deserialization, upload of executable files, expression language injection",
	xss: "input is rendered as script in a page",
	"client-side": "CSRF, CORS, clickjacking, open redirects, missing origin checks, CSV formula injection",
	"integer-overflow": "arithmetic overflows, underflows, or converts between numeric types wrongly, even when a buffer overflow follows",
	"buffer-overflow": "a write past the bounds of a buffer: stack or heap overflow, out-of-bounds write, off-by-one, wrong buffer size",
	"out-of-bounds-read": "a read past the bounds of a buffer",
	"use-after-free": "use of freed memory, double free, dangling pointers",
	"type-confusion": "memory is accessed as an incompatible type",
	"format-string": "input is used as a format string",
	"memory-corruption": "other memory errors: uninitialized memory, NULL dereference, invalid free, wild pointers",
	"weak-cryptography": "weak or broken algorithms, short keys, predictable randomness, missing signature verification, missing encryption, weak password hashing",
	"insecure-transport": "cleartext transmission, missing certificate or host name validation",
	"exposed-credentials": "a password, key, token, or other secret is hard-coded, committed, logged, or otherwise readable by others",
	"insecure-data-storage": "sensitive data stored in cleartext where other apps or users can read it",
	"data-leakage": "other information disclosure: verbose errors, debug output, directory listings, responses or timing that reveal data",
	"security-misconfiguration": "insecure defaults and settings, debug features left on, missing security headers",
	"vulnerable-dependency": "a vulnerable, outdated, or unmaintained third-party component",
	"untrusted-code-loading": "code, libraries, or updates loaded without an integrity check or from a search path others control",
	"race-condition": "a check and its use, or concurrent operations, are not synchronized",
	"business-logic-flaw": "workflow steps can be skipped or repeated, quantities or prices are not validated, features can be abused",
	"denial-of-service": "resource exhaustion, uncontrolled recursion or loops, ReDoS, missing rate limits other than on login",
	other: "none of the above; say in description what the weakness is",
};

/** Short hints for the worker's list; a type whose name says enough has none. */
const TYPE_HINTS: Partial<Record<FindingType, string>> = {
	"authentication-bypass": "missing or bypassable authentication, alternate paths, spoofing, replay",
	"weak-authentication": "no login attempt limits, weak password rules, default credentials, flawed reset or MFA",
	"session-management": "fixation, forgeable or predictable session tokens, no expiry or invalidation, cookie attributes",
	idor: "another user's object reached by changing its identifier",
	"broken-access-control": "missing or wrong function or role checks, mass assignment",
	"privilege-escalation": "excess privileges, wrong file or default permissions",
	"insecure-ipc": "exported mobile components, intents, deep links, WebView bridges",
	"database-injection": "SQL, NoSQL, LDAP, XPath",
	"path-traversal": "also file inclusion, arbitrary file read or write",
	"remote-code-execution": "eval, unsafe deserialization, executable uploads, expression language",
	"client-side": "CSRF, CORS, clickjacking, open redirects, origin checks",
	"integer-overflow": "also wrong numeric conversion",
	"buffer-overflow": "out-of-bounds write, off-by-one, wrong buffer size",
	"use-after-free": "also double free",
	"memory-corruption": "uninitialized memory, NULL dereference, invalid free",
	"weak-cryptography": "weak algorithms or keys, predictable randomness, missing signature check or encryption, weak password hashing",
	"insecure-transport": "cleartext transmission, certificate or host name checks",
	"exposed-credentials": "hard-coded, committed, or logged passwords, keys, tokens",
	"insecure-data-storage": "sensitive data in cleartext others can read",
	"data-leakage": "verbose errors, debug output, listings, revealing responses or timing",
	"security-misconfiguration": "insecure defaults, debug features on, missing security headers",
	"vulnerable-dependency": "vulnerable, outdated, or unmaintained components",
	"untrusted-code-loading": "code or updates without integrity check, hijackable search paths",
	"race-condition": "unsynchronized check and use, concurrent operations",
	"business-logic-flaw": "skippable workflow steps, unchecked quantities or prices, feature abuse",
	"denial-of-service": "resource exhaustion, ReDoS, rate limits other than on login",
};

/**
 * How report_finding's category is chosen: the selection procedure, the types by family with short
 * hints, and the close calls between them. The tool's parameter description, so the worker reads it
 * when it picks the value; also the message when a category is refused.
 */
export const FINDING_TYPE_HELP = [
	"Type of weakness. The report counts findings by type, and the fix follows the cause, so name the defect the fix would change:",
	"1. the type that names the defect itself;",
	"2. else the general type of its family (marked general);",
	"3. else a type named after a result (marked result); the result belongs in impact;",
	"4. else other.",
	"Report separate defects of a chain as separate findings.",
	"Types by family:",
	...FINDING_FAMILIES.filter((f) => f !== "other").map((family) => {
		const types = FINDING_TYPES.filter((t) => TYPE_FAMILY[t] === family).map((t) => {
			const marks = [GENERAL_TYPES[family] === t ? "general" : "", RESULT_TYPES.includes(t) ? "result" : ""].filter(Boolean).join(", ");
			const note = [marks, TYPE_HINTS[t] ?? ""].filter(Boolean).join(": ");
			return note ? `${t} (${note})` : t;
		});
		return `- ${family}: ${types.join("; ")}`;
	}),
	"Close calls: no login attempt limit is weak-authentication, reaching a function without login authentication-bypass, a forgeable session token session-management. " +
		"Changing an id to read another user's object is idor; an admin function open to users is broken-access-control. " +
		"An integer overflow causing a buffer overflow is integer-overflow; a race causing a use after free is race-condition. " +
		"A hard-coded password or encryption key is exposed-credentials; a weak password hash is weak-cryptography; an IDOR that leaks data is idor. " +
		"SSTI or a buffer overflow that runs code keeps its own type.",
].join("\n");

const FAMILY_TYPES = Object.fromEntries(
	FINDING_FAMILIES.map((family) => {
		const types = FINDING_TYPES.filter((t) => TYPE_FAMILY[t] === family);
		const general = GENERAL_TYPES[family];
		return [family, general ? [general, ...types.filter((t) => t !== general)] : types];
	}),
) as Record<FindingFamily, FindingType[]>;

/** The types of a family, its general type first. */
export function typesOfFamily(family: FindingFamily): FindingType[] {
	return FAMILY_TYPES[family];
}

/**
 * A recorded category as a reader sees it: a type's name, or for records of earlier versions the
 * family's name; anything else as recorded.
 */
export function categoryLabel(category: string, names: { types: Record<string, string>; families: Record<string, string> }): string {
	const type = exactType(category);
	if (type) return names.types[type] ?? category;
	const family = exactFamily(category);
	return family ? (names.families[family] ?? category) : category;
}

function accepts(family: FindingFamily, type: FindingType): boolean {
	return TYPE_FAMILY[type] === family || !!LEGACY_FAMILIES[type]?.includes(family);
}

function slug(value: string): string {
	return value.trim().toLowerCase().replace(/[\s_]+/g, "-");
}

/** The type named exactly (case and separators ignored), or undefined. */
export function exactType(category: string | null | undefined): FindingType | undefined {
	if (!category) return undefined;
	const s = slug(category);
	return (FINDING_TYPES as readonly string[]).includes(s) ? (s as FindingType) : undefined;
}

/** The family named exactly (one of the 13 types of earlier versions), or undefined. */
export function exactFamily(category: string | null | undefined): FindingFamily | undefined {
	if (!category) return undefined;
	const s = slug(category);
	return (FINDING_FAMILIES as readonly string[]).includes(s) ? (s as FindingFamily) : undefined;
}

// Free-form categories recorded by earlier versions (docs/DESIGN.md §17.11).
// A keyword matches only where a token starts (after a character that is not a letter or digit), so
// "rce" does not match "resource" and "acl" does not match "oracle". `stems` may continue into the
// rest of the token ("authori" matches "authorization"); `words` must be the whole token.
// Keep keywords unambiguous: a category whose words name several types is left to the CWE or the model.
type Keywords<T> = Array<{ key: T; stems?: string; words?: string }>;

const TYPE_KEYWORDS: Keywords<FindingType> = [
	{ key: "authentication-bypass", stems: "auth(entication)?-bypass|missing-auth|unauthenticat" },
	{ key: "weak-authentication", stems: "brute|weak-password|password-(policy|reset|recovery)|account-lockout|login-attempt|default-(credential|password)", words: "mfa|2fa|otp" },
	{ key: "session-management", stems: "session|cookie|token-?(lifetime|expir)|logout" },
	{ key: "idor", words: "idor|bola" },
	{ key: "broken-access-control", stems: "access-?control|authori[sz]|unauthori[sz]|ownership|tenant|multi-?tenan|mass-assignment", words: "bfla|acl|acls|authz" },
	{ key: "privilege-escalation", stems: "privilege|permission|setuid", words: "lpe|eop" },
	{ key: "insecure-ipc", stems: "ipc|intent|exported|deep-?link|broadcast|content-provider|javascript-interface|webview-bridge" },
	{ key: "ssrf", words: "ssrf" },
	{ key: "ssti", stems: "template-injection|server-side-template", words: "ssti" },
	{ key: "command-injection", stems: "command|os-command|shell-injection|cmdi" },
	{ key: "database-injection", stems: "sqli|sql-?injection|nosql|ldap|xpath", words: "sql" },
	{ key: "path-traversal", stems: "traversal|file-inclusion|arbitrary-file", words: "lfi|rfi" },
	{ key: "xxe", stems: "xml-external", words: "xxe" },
	{ key: "remote-code-execution", stems: "remote-code|code-execution|code-injection|deserial|file-upload|unrestricted-upload", words: "rce" },
	{ key: "xss", stems: "xss|cross-site-scripting" },
	{ key: "client-side", stems: "csrf|xsrf|cross-site-request|clickjack|open-?redirect|client-side|postmessage", words: "cors" },
	{ key: "integer-overflow", stems: "integer|int-overflow|numeric-conversion" },
	{ key: "buffer-overflow", stems: "buffer-overflow|stack-buffer|heap-buffer|heap-overflow|buffer-underwrite|out-of-bounds-write|oob-write|off-by-one" },
	{ key: "out-of-bounds-read", stems: "out-of-bounds-read|oob-read|over-?read|under-?read" },
	{ key: "use-after-free", stems: "use-after-free|double-free|dangling", words: "uaf" },
	{ key: "type-confusion", stems: "type-confusion" },
	{ key: "format-string", stems: "format-string" },
	{ key: "memory-corruption", stems: "memory-(safety|corruption)|null-(pointer|deref)|uninitiali[sz]ed|wild-pointer|write-what-where" },
	{ key: "weak-cryptography", stems: "crypt|encrypt|decrypt|hash|random|entropy|cipher|key-?management|padding-oracle|signature" },
	{ key: "insecure-transport", stems: "certificate|cleartext-trans|plaintext-trans|transport|pinning", words: "tls|ssl|mitm" },
	{ key: "exposed-credentials", stems: "hard-?coded|secret|api-?key|credential-(exposure|leak|disclosure)|(exposed|leaked)-(credential|secret|key|token)" },
	{ key: "insecure-data-storage", stems: "insecure-storage|data-storage|cleartext-storage|plaintext-storage|shared-?pref|keychain" },
	{ key: "data-leakage", stems: "expos|disclos|data-leak|info-leak|information|sensitive|privacy|logging|verbose|enumerat|stack-?trace", words: "pii" },
	{ key: "security-misconfiguration", stems: "config|misconfig|header|debug|default|hardening|deploy" },
	{ key: "vulnerable-dependency", stems: "dependenc|outdated|third-party|vulnerable-(component|librar|package)|unmaintained", words: "sbom" },
	{ key: "untrusted-code-loading", stems: "subresource-integrity|dll-hijack|search-path|untrusted-(code|update|librar)|unsigned-update|code-signing", words: "sri" },
	{ key: "race-condition", stems: "race-?condition|concurren|synchroni", words: "race|toctou" },
	{ key: "business-logic-flaw", stems: "business|workflow|abuse", words: "logic" },
	{ key: "denial-of-service", stems: "availab|denial|rate-?limit|exhaust|throttl|resource-consumption|memory-leak|resource-leak", words: "dos|ddos|redos" },
];

/** Words that name a family but no single type of it; used only when no type keyword matches. */
const FAMILY_KEYWORDS: Keywords<FindingFamily> = [
	{ key: "authentication", stems: "authenticat|login|credential|password", words: "auth|authn" },
	{ key: "injection", stems: "inject" },
	{ key: "cross-site", stems: "cross-?site" },
	{ key: "memory-safety", stems: "memory|buffer|overflow|out-of-bounds|pointer", words: "oob" },
	{ key: "supply-chain", stems: "supply-?chain" },
];

function patterns<T>(table: Keywords<T>): Array<[RegExp, T]> {
	return table.map(({ key, stems, words }) => {
		const alts = [stems ? `(?:${stems})` : "", words ? `(?:${words})(?![a-z0-9])` : ""].filter(Boolean).join("|");
		return [new RegExp(`(?<![a-z0-9])(?:${alts})`), key];
	});
}
const TYPE_PATTERNS = patterns(TYPE_KEYWORDS);
const FAMILY_PATTERNS = patterns(FAMILY_KEYWORDS);
const OTHER_NAMES = /^(other|misc|miscellaneous|general)$/;

/**
 * Every type whose keywords occur in a free-form category, in list order. General and result types
 * are dropped when a specific type also matches, as the selection procedure would.
 */
export function typesFromCategory(category: string | null | undefined): FindingType[] {
	if (!category) return [];
	const s = slug(category);
	if (OTHER_NAMES.test(s)) return ["other"];
	const hits = TYPE_PATTERNS.filter(([re]) => re.test(s)).map(([, type]) => type);
	const specific = hits.filter((t) => !LOW_PRIORITY.has(t));
	return specific.length ? specific : hits;
}

/** Families named by a category: exactly (an earlier type), or by keywords when no type keyword matches. */
export function familiesFromCategory(category: string | null | undefined): FindingFamily[] {
	const exact = exactFamily(category);
	if (exact) return [exact];
	if (!category || typesFromCategory(category).length) return [];
	const s = slug(category);
	return FAMILY_PATTERNS.filter(([re]) => re.test(s)).map(([, family]) => family);
}

/** Map a recorded category to a type: exact names first, then keywords when they name exactly one type. */
export function typeFromCategory(category: string | null | undefined): FindingType | undefined {
	const exact = exactType(category);
	if (exact) return exact;
	if (exactFamily(category)) return undefined;
	const hits = typesFromCategory(category);
	return hits.length === 1 ? hits[0] : undefined;
}

// Common CWE ids by type: the CWE Top 25 (2023 to 2025), the weaknesses web, mobile, and binary reviews
// report most often, and the entries MITRE suggests instead of deprecated ones. Assignments follow the
// selection rule in FINDING_TYPE_HELP (an integer overflow to buffer overflow is integer-overflow).
// Every id is checked against the catalog by test/report.test.ts: it must exist and must not be
// prohibited for mapping (see docs/DESIGN.md §17.12).
const CWE_TYPES: Record<FindingType, number[]> = {
	"authentication-bypass": [287, 288, 290, 294, 302, 303, 304, 305, 306],
	"weak-authentication": [307, 308, 309, 521, 620, 640, 1390, 1391, 1392, 1393],
	"session-management": [384, 539, 565, 614, 1004, 1275, 1462, 1463, 1464],
	idor: [566, 639],
	"broken-access-control": [284, 285, 425, 552, 862, 863, 915, 1220],
	"privilege-escalation": [250, 266, 267, 268, 269, 270, 272, 276, 281, 732],
	"insecure-ipc": [749, 925, 926, 927],
	ssrf: [918],
	ssti: [1336],
	"command-injection": [77, 78, 88],
	"database-injection": [89, 90, 91, 643, 943],
	"path-traversal": [22, 23, 35, 36, 73, 98],
	xxe: [611],
	"remote-code-execution": [94, 95, 96, 97, 434, 470, 502, 917],
	xss: [79, 80, 83, 87],
	"client-side": [346, 352, 601, 942, 1021, 1022, 1236, 1385],
	"integer-overflow": [190, 191, 680, 681],
	"buffer-overflow": [120, 121, 122, 124, 131, 193, 786, 787, 788, 805, 806],
	"out-of-bounds-read": [125, 126, 127],
	"use-after-free": [415, 416, 825],
	"type-confusion": [843],
	"format-string": [134],
	"memory-corruption": [119, 123, 129, 170, 457, 466, 468, 476, 562, 587, 590, 690, 761, 762, 763, 822, 823, 824],
	"weak-cryptography": [
		256, 257, 261, 311, 322, 323, 324, 325, 326, 327, 328, 329, 330, 331, 335, 336, 337, 338, 340, 347, 759, 760, 780, 916, 1204, 1240, 1241,
	],
	"insecure-transport": [295, 297, 319, 523, 599],
	"exposed-credentials": [13, 259, 260, 321, 522, 798],
	"insecure-data-storage": [312, 524, 922],
	"data-leakage": [200, 201, 202, 203, 204, 208, 209, 210, 213, 215, 359, 497, 525, 532, 538, 548, 598, 615, 1230],
	"security-misconfiguration": [11, 15, 489, 693, 756, 1173, 1188],
	"vulnerable-dependency": [1104, 1329, 1357, 1395],
	"untrusted-code-loading": [426, 427, 494, 829, 830],
	"race-condition": [362, 366, 367, 820, 821],
	"business-logic-flaw": [435, 440, 444, 641, 837, 841, 1284],
	"denial-of-service": [400, 405, 407, 409, 674, 770, 776, 799, 834, 835, 920, 1050, 1325, 1333],
	other: [],
};

/** Broad CWE ids that name a family but no single type of it. */
const CWE_FAMILIES: Partial<Record<FindingFamily, number[]>> = {
	injection: [20, 74, 93, 113, 117],
	"supply-chain": [506, 912],
};

/** The ids of both tables, for the catalog check in the tests. */
export const MAPPED_CWE_IDS: readonly number[] = [...Object.values(CWE_TYPES).flat(), ...Object.values(CWE_FAMILIES).flat()];

const CWE_INDEX = new Map<number, FindingType>();
for (const [type, ids] of Object.entries(CWE_TYPES) as Array<[FindingType, number[]]>) for (const id of ids) if (!CWE_INDEX.has(id)) CWE_INDEX.set(id, type);
const CWE_FAMILY_INDEX = new Map<number, FindingFamily>();
for (const [family, ids] of Object.entries(CWE_FAMILIES) as Array<[FindingFamily, number[]]>) for (const id of ids) if (!CWE_FAMILY_INDEX.has(id)) CWE_FAMILY_INDEX.set(id, family);

/** "CWE-639", "cwe 639", "639" -> "CWE-639"; anything else -> undefined. */
export function normalizeCwe(value: string | null | undefined): string | undefined {
	const m = /^\s*(?:cwe)?[\s:_-]*(\d{1,5})\s*$/i.exec(String(value ?? ""));
	return m ? `CWE-${Number(m[1])}` : undefined;
}

export function typeFromCwe(cwe: string | null | undefined): FindingType | undefined {
	const n = normalizeCwe(cwe);
	return n ? CWE_INDEX.get(Number(n.slice(4))) : undefined;
}

/** The family of a CWE id: its type's family, or the family a broad id names. */
export function familyFromCwe(cwe: string | null | undefined): FindingFamily | undefined {
	const type = typeFromCwe(cwe);
	if (type) return TYPE_FAMILY[type];
	const n = normalizeCwe(cwe);
	return n ? CWE_FAMILY_INDEX.get(Number(n.slice(4))) : undefined;
}

/** Number of CWE ids the tables map (for documentation and tests). */
export const MAPPED_CWE_COUNT = new Set(MAPPED_CWE_IDS).size;

export type TypeResolution =
	| { type: FindingType; source: "category" | "cwe" | "both" }
	/**
	 * The model chooses among `candidates`.
	 * "conflict": the category and the CWE disagree, or the category's words name several types (the CWE's type comes first when there is one).
	 * "family": the records name a family but not which of its types (its general type comes first).
	 * "unmapped": neither maps, so the whole list.
	 */
	| { type: undefined; candidates: FindingType[]; reason: "conflict" | "family" | "unmapped" };

function uniq(types: FindingType[]): FindingType[] {
	return [...new Set(types)];
}

function undecided(candidates: FindingType[], reason: "conflict" | "family" | "unmapped"): TypeResolution {
	const list = uniq(candidates);
	return list.length === 1 ? { type: list[0]!, source: "category" } : { type: undefined, candidates: list, reason };
}

/**
 * Decide a finding's type without a model when possible.
 * A category recorded as a type (other than "other") decides on its own: the worker chose it with the
 * selection rules, and the run report shows the same value. Only records of earlier versions (the 13
 * earlier types, now families, and free-form categories) and "other" use the CWE tables:
 * - an earlier type is a family; a CWE whose type that family accepts decides, otherwise the model
 *   chooses among the family's types (and the CWE's type when they disagree);
 * - a free-form category is matched to types by keywords, or to families when no type keyword matches;
 *   a category and CWE that agree, or only one of them that maps, decide;
 * - a disagreement or no mapping at all is left to the model (with candidates).
 */
export function resolveType(category: string | null | undefined, cwe: string | null | undefined): TypeResolution {
	const fromCwe = typeFromCwe(cwe);
	const cweFamily = familyFromCwe(cwe);
	const exact = exactType(category);
	if (exact && exact !== "other") return { type: exact, source: fromCwe === exact ? "both" : "category" };
	const hits = typesFromCategory(category);
	if (exact === "other" || hits[0] === "other") {
		if (fromCwe) return { type: fromCwe, source: "cwe" };
		return cweFamily ? undecided(typesOfFamily(cweFamily), "family") : { type: "other", source: "category" };
	}
	const families = familiesFromCategory(category);
	if (exactFamily(category)) {
		const family = families[0]!;
		if (fromCwe && accepts(family, fromCwe)) return { type: fromCwe, source: "both" };
		if (fromCwe) return undecided([fromCwe, ...typesOfFamily(family)], "conflict");
		return undecided(typesOfFamily(family), "family");
	}
	if (hits.length) {
		if (fromCwe && hits.includes(fromCwe)) return { type: fromCwe, source: "both" };
		// A general or result type and a CWE of the same family: the CWE names the defect more precisely.
		if (fromCwe && hits.every((t) => LOW_PRIORITY.has(t) && TYPE_FAMILY[t] === TYPE_FAMILY[fromCwe])) return { type: fromCwe, source: "both" };
		if (fromCwe) return undecided([fromCwe, ...hits], "conflict");
		if (hits.length === 1 && (!cweFamily || TYPE_FAMILY[hits[0]!] === cweFamily)) return { type: hits[0]!, source: cweFamily ? "both" : "category" };
		return undecided([...hits, ...(cweFamily ? typesOfFamily(cweFamily) : [])], "conflict");
	}
	if (families.length) {
		if (fromCwe && families.some((f) => accepts(f, fromCwe))) return { type: fromCwe, source: "both" };
		if (fromCwe) return undecided([fromCwe, ...families.flatMap(typesOfFamily)], "conflict");
		if (cweFamily && families.includes(cweFamily)) return undecided(typesOfFamily(cweFamily), "family");
		return undecided([...families.flatMap(typesOfFamily), ...(cweFamily ? typesOfFamily(cweFamily) : [])], families.length === 1 && !cweFamily ? "family" : "conflict");
	}
	if (fromCwe) return { type: fromCwe, source: "cwe" };
	if (cweFamily) return undecided(typesOfFamily(cweFamily), "family");
	return { type: undefined, candidates: [...FINDING_TYPES], reason: "unmapped" };
}

/**
 * The type shown when neither the records nor the model decide: the CWE's type or the first type the
 * category named, the family's general type, or other. A family without a general type (injection)
 * shows other rather than a guess at one of its specific types.
 */
export function fallbackType(resolution: TypeResolution): FindingType {
	if (resolution.type) return resolution.type;
	if (resolution.reason === "conflict") return resolution.candidates[0]!;
	if (resolution.reason === "family") {
		const family = TYPE_FAMILY[resolution.candidates[0]!];
		return GENERAL_TYPES[family] ?? "other";
	}
	return "other";
}
