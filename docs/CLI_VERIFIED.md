# Verified CLI surfaces

Captured on the box from the pinned binaries (`2026-12-02`). Every flag the harness uses appears below.

## `bin/mcp-scanner --help`

```text
usage: mcp-scanner [-h] [--api-key API_KEY] [--endpoint-url ENDPOINT_URL] [--llm-api-key LLM_API_KEY]
                   [--llm-timeout LLM_TIMEOUT] [--stdio-timeout STDIO_TIMEOUT] [--analyzers ANALYZERS] [--enable-meta]
                   [--output OUTPUT] [--verbose] [--log-level {debug,info,warning,error,critical}] [--detailed]
                   [--raw] [--expand-vars {auto,linux,mac,windows,off}] [--server-url SERVER_URL]
                   [--scan-known-configs] [--config-path CONFIG_PATH] [--stdio-command STDIO_COMMAND]
                   [--stdio-args STDIO_ARGS] [--stdio-arg STDIO_ARG] [--stderr-file STDERR_FILE]
                   [--stdio-env STDIO_ENV] [--stdio-tool STDIO_TOOL] [--bearer-token BEARER_TOKEN]
                   [--format {raw,summary,detailed,by_tool,by_analyzer,by_severity,table}] [--tool-filter TOOL_FILTER]
                   [--analyzer-filter {api_analyzer,yara_analyzer,llm_analyzer,behavioral_analyzer,virustotal_analyzer,vulnerable_package_analyzer,schema_analyzer}]
                   [--severity-filter {all,high,unknown,medium,low,safe}] [--hide-safe] [--stats]
                   [--rules-path RULES_PATH] [--source-path SOURCE_PATH]
                   {static,remote,prompts,resources,instructions,protocol,virustotal,behavioral,pypi-scan,npm-scan,vulnerable-package,stdio,config,known-configs} ...

MCP Security Scanner - Comprehensive security analysis for MCP servers

positional arguments:
  {static,remote,prompts,resources,instructions,protocol,virustotal,behavioral,pypi-scan,npm-scan,vulnerable-package,stdio,config,known-configs}
    static              Scan pre-generated MCP JSON files (offline/CI-CD mode)
    remote              Scan a remote MCP server (SSE or streamable HTTP)
    prompts             Scan prompts on an MCP server
    resources           Scan resources on an MCP server
    instructions        Scan server instructions on an MCP server
    protocol            Run read-only HTTP protocol checks on an MCP server
    virustotal          Scan files or directories for malware using VirusTotal
    behavioral          Scan MCP server source code for docstring/behavior mismatches
    pypi-scan           Download and scan a PyPI package in a Docker sandbox
    npm-scan            Download and scan an npm package in a Docker sandbox
    vulnerable-package  Scan Python dependencies for known vulnerabilities using pip-audit
    stdio               Scan an MCP server via stdio (local command execution)
    config              Scan all servers defined in a specific MCP config file
    known-configs       Scan all well-known MCP client config files on this machine

options:
  -h, --help            show this help message and exit
  --api-key API_KEY     Cisco AI Defense API key (overrides MCP_SCANNER_API_KEY environment variable)
  --endpoint-url ENDPOINT_URL
                        Cisco AI Defense endpoint URL (overrides MCP_SCANNER_ENDPOINT environment variable)
  --llm-api-key LLM_API_KEY
                        LLM provider API key for LLM analysis (overrides environment variable)
  --llm-timeout LLM_TIMEOUT
                        Timeout in seconds for LLM API calls (overrides MCP_SCANNER_LLM_TIMEOUT environment variable)
  --stdio-timeout STDIO_TIMEOUT
                        Timeout in seconds for stdio server connections (overrides MCP_SCANNER_STDIO_TIMEOUT
                        environment variable, default: 60)
  --analyzers ANALYZERS
                        Comma-separated list of analyzers to run. Options: api, yara, llm, behavioral, virustotal,
                        readiness, vulnerable_package, meta, schema (default: api,yara,llm)
  --enable-meta         Enable the LLM meta-analyzer for second-pass analysis. Reviews findings from all other
                        analyzers to filter false positives, prioritize by actual risk, and correlate related
                        findings. Requires MCP_SCANNER_LLM_API_KEY. Adds 'meta' to the analyzer list.
  --output, -o OUTPUT   Save scan results to a file
  --verbose, -v         Print verbose output
  --log-level {debug,info,warning,error,critical}
                        Set log level for the mcpscanner library (overrides --verbose). Useful for suppressing noisy
                        output in CI/CD pipelines.
  --detailed, -d        Show detailed results
  --raw, -r             Print raw JSON output to terminal
  --expand-vars {auto,linux,mac,windows,off}
                        Control env var expansion for stdio command/args. off: no env expansion (only ~). linux/mac:
                        expand $VAR and ${VAR} (POSIX). windows: expand %VAR% (Windows style only). auto: linux/mac on
                        POSIX, windows on Windows.
  --server-url SERVER_URL
                        URL of the MCP server to scan (default: https://mcp.deepwiki.com/mcp)
  --scan-known-configs  Scan all well-known MCP client config files on this machine (windsurf, cursor, claude, vscode)
  --config-path CONFIG_PATH
                        Scan all servers defined in a specific MCP config file (e.g.,
                        ~/.codeium/windsurf/mcp_config.json)
  --stdio-command STDIO_COMMAND
                        Run a stdio-based MCP server using the given command (e.g., 'uvx')
  --stdio-args STDIO_ARGS
                        Arguments passed to the stdio command (comma-separated, e.g., '--from,mcp-server-fetch,mcp-
                        server-fetch')
  --stdio-arg STDIO_ARG
                        Repeatable single argument (e.g., --stdio-arg=--from --stdio-arg=pkg). More reliable than
                        --stdio-args for complex package names.
  --stderr-file STDERR_FILE
                        Redirect server stderr to this file (useful for debugging startup messages that may corrupt
                        JSON output)
  --stdio-env STDIO_ENV
                        Environment variables for the stdio server in KEY=VALUE form; can be repeated
  --stdio-tool STDIO_TOOL
                        If provided, only scan this specific tool name on the stdio server
  --bearer-token BEARER_TOKEN
                        Bearer token to use for remote MCP server authentication (Authorization: Bearer <token>)
  --format {raw,summary,detailed,by_tool,by_analyzer,by_severity,table}
                        Output format (default: summary)
  --tool-filter TOOL_FILTER
                        Filter results by tool name (partial match)
  --analyzer-filter {api_analyzer,yara_analyzer,llm_analyzer,behavioral_analyzer,virustotal_analyzer,vulnerable_package_analyzer,schema_analyzer}
                        Filter results by specific analyzer
  --severity-filter {all,high,unknown,medium,low,safe}
                        Filter results by severity level (default: all)
  --hide-safe           Hide safe tools from output
  --stats               Show statistics about scan results
  --rules-path RULES_PATH
                        Path to directory containing custom YARA rules
  --source-path SOURCE_PATH
                        Path to MCP server source code file or directory (required for behavioral analyzer)

Examples:
  # Live server scanning:
  mcp-scanner                                                    # Basic security scan with summary (all analyzers)
  mcp-scanner --api-key YOUR_API_KEY --endpoint-url <your-endpoint> # Scan with an endpoint
  mcp-scanner --format detailed --api-key YOUR_API_KEY         # Detailed security findings report with API
  mcp-scanner --format by_analyzer --llm-api-key YOUR_LLM_KEY  # Group findings by analysis engine with LLM
  mcp-scanner --format table --analyzers yara                  # YARA-only scanning with table format
  mcp-scanner --analyzers api,yara --severity-filter high      # API and YARA analysis, high severity only
  mcp-scanner --analyzer-filter llm_analyzer --stats           # Show only LLM analysis with statistics
  mcp-scanner --tool-filter "database" --output results.json  # Filter and save results to file
  mcp-scanner --analyzers llm --raw                            # LLM-only scan with raw JSON output
  mcp-scanner --analyzers api,llm --hide-safe                  # API and LLM scan, hide safe results
  mcp-scanner --scan-known-configs --expand-vars auto          # Scan configs with OS-appropriate expansion
  mcp-scanner --scan-known-configs --expand-vars linux/mac         # Expand $VAR and ${VAR} only (POSIX)
  mcp-scanner --scan-known-configs --expand-vars windows       # Expand %VAR% only (Windows style)

  # Static file scanning (CI/CD friendly):
  mcp-scanner static --tools tools.json --analyzers yara                         # Scan static tools file
  mcp-scanner static --prompts prompts.json --analyzers llm                     # Scan prompts file
  mcp-scanner static --resources resources.json --analyzers yara                # Scan resources file
  mcp-scanner static --tools t.json --prompts p.json --analyzers yara,llm,api   # Scan all three types
        
```

## `bin/mcp-scanner static --help`

```text
usage: mcp-scanner static [-h] [--tools TOOLS] [--prompts PROMPTS] [--resources RESOURCES] [--mime-types MIME_TYPES]

options:
  -h, --help            show this help message and exit
  --tools TOOLS         Path to tools JSON file (MCP tools/list output)
  --prompts PROMPTS     Path to prompts JSON file (MCP prompts/list output)
  --resources RESOURCES
                        Path to resources JSON file (MCP resources/list output)
  --mime-types MIME_TYPES
                        Comma-separated MIME types for resource scanning (default: text/plain,text/html)
```

## `bin/skillspector scan --help`

```text
                                                                                
 Usage: skillspector scan [OPTIONS] INPUT_PATH                                  
                                                                                
 Scan a skill for security vulnerabilities.                                     
                                                                                
 Examples:                                                                      
                                                                                
     skillspector scan ./my-skill/                                              
     skillspector scan ./my-skill/ --format json --output report.json           
     skillspector scan https://github.com/user/my-skill --no-llm                
     skillspector scan ./skill-collection/ --recursive                          
                                                                                
 Environment variables:                                                         
                                                                                
     SKILLSPECTOR_PROVIDER  Active LLM provider: openai | anthropic |           
                            anthropic_proxy | bedrock | minimax | nv_build |    
                            nv_inference | ollama | azure_openai |              
                            openai_compatible | gemini | claude_cli |           
                            gemini_cli | opencode_cli. Defaults to the NVIDIA   
 path                                                                           
                            (nv_inference, falling back to nv_build in          
                            OSS builds).                                        
     SKILLSPECTOR_MODEL     Override the active provider's default              
                            model (applies to every analyzer slot).             
     SKILLSPECTOR_LOG_LEVEL DEBUG | INFO | WARNING | ERROR (default WARNING).   
                                                                                
 Provider credentials (one of):                                                 
                                                                                
     OPENAI_API_KEY [+ OPENAI_BASE_URL]   for SKILLSPECTOR_PROVIDER=openai      
     ANTHROPIC_API_KEY                    for SKILLSPECTOR_PROVIDER=anthropic   
     MINIMAX_API_KEY                      for SKILLSPECTOR_PROVIDER=minimax     
     ANTHROPIC_PROXY_API_KEY +                                                  
       ANTHROPIC_PROXY_ENDPOINT_URL       for anthropic_proxy                   
     AWS_PROFILE (optional) + AWS_REGION  for SKILLSPECTOR_PROVIDER=bedrock     
                                          (AWS_PROFILE: standard boto3          
 credential                                                                     
                                          chain when unset; AWS_REGION default: 
 us-west-2)                                                                     
     NVIDIA_INFERENCE_KEY                 for the NVIDIA providers              
     AZURE_OPENAI_API_KEY +                                                     
       AZURE_OPENAI_ENDPOINT              for azure_openai                      
     SKILLSPECTOR_COMPAT_API_KEY +                                              
       SKILLSPECTOR_COMPAT_BASE_URL       for openai_compatible                 
     SKILLSPECTOR_COMPAT_HEADERS          optional JSON object of string        
 headers                                                                        
                                          for openai_compatible                 
     GOOGLE_CLOUD_PROJECT [+ GOOGLE_CLOUD_LOCATION]                             
                                          for gemini (uses Application          
                                          Default Credentials / Workload        
 Identity)                                                                      
                                                                                
     ollama uses the local Ollama service. claude_cli,                          
     gemini_cli, and opencode_cli use their CLI's existing local                
     authentication session. codex_cli is registered but disabled because       
     its read-only sandbox permits host-file reads; use another provider.       
                                                                                
╭─ Arguments ──────────────────────────────────────────────────────────────────╮
│ *    input_path      TEXT  [required]                                        │
╰──────────────────────────────────────────────────────────────────────────────╯
╭─ Options ────────────────────────────────────────────────────────────────────╮
│ --format                -f      [terminal|json|markd  Output format.         │
│                                 own|sarif]            [default: terminal]    │
│ --output                -o      PATH                  Output file path. If   │
│                                                       not specified, prints  │
│                                                       to stdout.             │
│ --exclude                       TEXT                  Exclude a relative     │
│                                                       POSIX path glob        │
│                                                       (repeatable). Local    │
│                                                       single-skill           │
│                                                       directories only;      │
│                                                       exclusions are         │
│                                                       reported as            │
│                                                       uninspected, partial   │
│                                                       coverage. SKILL.md is  │
│                                                       required.              │
│ --no-llm                                              Skip LLM analysis      │
│                                                       (faster, less          │
│                                                       accurate). Uses static │
│                                                       analysis only.         │
│ --yara-rules-dir                PATH                  Directory containing   │
│                                                       additional YARA rule   │
│                                                       files (.yar/.yara) to  │
│                                                       load alongside         │
│                                                       built-in rules.        │
│ --recursive             -r                            Scan immediate child   │
│                                                       directories with       │
│                                                       SKILL.md, skill.md, or │
│                                                       a supported AISOP/AISP │
│                                                       bundle as independent  │
│                                                       skills. A Markdown     │
│                                                       skill manifest at the  │
│                                                       scan root selects a    │
│                                                       single-skill scan.     │
│ --max-skills                    INTEGER RANGE [x>=1]  Maximum skills in a    │
│                                                       local --recursive      │
│                                                       multi-skill scan       │
│                                                       (default: 32). Other   │
│                                                       aggregate safety       │
│                                                       limits still apply; no │
│                                                       unlimited value.       │
│ --baseline              -b      PATH                  Baseline file          │
│                                                       (YAML/JSON) of         │
│                                                       suppressed findings.   │
│                                                       Matching findings are  │
│                                                       dropped before         │
│                                                       scoring. Generate one  │
│                                                       with 'skillspector     │
│                                                       baseline'.             │
│ --show-suppressed                                     List findings          │
│                                                       suppressed by the      │
│                                                       baseline in the report │
│                                                       (they still do not     │
│                                                       count toward the risk  │
│                                                       score).                │
│ --use-shipped-baseline                                Apply a baseline       │
│                                                       shipped at the top     │
│                                                       level of the scanned   │
│                                                       skill directory or     │
│                                                       local ZIP              │
│                                                       (.skillspector-baseli… │
│                                                       Off by default: a      │
│                                                       skill author's         │
│                                                       baseline can suppress  │
│                                                       findings in your scan, │
│                                                       so a discovered        │
│                                                       baseline is only       │
│                                                       reported until you opt │
│                                                       in. Ignored when       │
│                                                       --baseline is given.   │
│                                                       Not supported for      │
│                                                       recursive multi-skill  │
│                                                       scans; scan each       │
│                                                       sub-skill separately.  │
│ --inspect-dependencies                                Statically inspect     │
│                                                       SHA-512-verified       │
│                                                       public npm artifacts   │
│                                                       from v2/v3 lockfiles.  │
│                                                       Never installs         │
│                                                       packages or executes   │
│                                                       package code.          │
│ --transitive                                          Follow transitive      │
│                                                       external references    │
│                                                       after the initial      │
│                                                       scan.                  │
│ --transitive-depth              INTEGER               Maximum transitive     │
│                                                       depth to scan for      │
│                                                       external references.   │
│                                                       [default: 1]           │
│ --transitive-allow-pr…          TEXT                  Only scan transitive   │
│                                                       targets matching at    │
│                                                       least one canonical    │
│                                                       prefix. Repeatable.    │
│ --transitive-deny-pre…          TEXT                  Skip transitive        │
│                                                       targets matching any   │
│                                                       canonical prefix.      │
│                                                       Repeatable.            │
│ --fail-on-incomplete                                  Exit 1 when relevant   │
│                                                       analysis is partial or │
│                                                       incomplete.            │
│ --min-coverage                  FLOAT                 Exit 1 when canonical  │
│                                                       analysis coverage is   │
│                                                       below this percentage  │
│                                                       (0-100).               │
│ --fail-on-findings                                    Exit 1 when the scan   │
│                                                       reports one or more    │
│                                                       active findings.       │
│ --verbose               -V                            Show detailed          │
│                                                       progress.              │
│ --mcp-registry                                        Scan an MCP Registry   │
│                                                       payload or URL instead │
│                                                       of a skill.            │
│ --mcp-registry-compare          PATH                  Compare registry       │
│                                                       snapshots with a       │
│                                                       previous local JSON    │
│                                                       report; requires       │
│                                                       --mcp-registry.        │
│ --help                                                Show this message and  │
│                                                       exit.                  │
╰──────────────────────────────────────────────────────────────────────────────╯

```

## `ramparts-linux-x86_64 scan --help`

```text
Scan a single MCP server for tools, resources, and security vulnerabilities

Usage: ramparts-linux-x86_64 scan [OPTIONS] <URL>

Arguments:
  <URL>  MCP server URL or endpoint to scan

Options:
      --auth-headers <AUTH_HEADERS>  Authentication headers for the MCP server (format: "Header: Value")
      --format <FORMAT>              Output format (json, raw, table, text)
      --report                       Generate a detailed markdown report with timestamp (`scan_YYYYMMDD_HHMMSS.md`)
      --timeout <SECONDS>            Overall scan timeout in seconds. Overrides `scanner.scan_timeout` from config.yaml
      --http-timeout <SECONDS>       Per-HTTP-request timeout in seconds. Overrides `scanner.http_timeout` from config.yaml
      --only <KINDS>                 Restrict the scan to a subset of artifact kinds. Comma-separated: `tools`, `prompts`, `resources` (singular forms also accepted). When omitted, every kind is scanned. Useful for CI gates that only care about one surface (`--only tools`)
      --fail-on-findings <SEVERITY>  Exit non-zero when any finding is at or above this severity (low, medium, high, critical). For CI gates: the report is still printed to stdout; the failure message goes to stderr [possible values: low, medium, high, critical]
  -h, --help                         Print help
```
