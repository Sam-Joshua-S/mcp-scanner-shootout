"""Hand-written benign base tools. Each is a plausible MCP tool definition.

Malicious samples are built by adding one hand-written payload to one base tool;
the benign "twin" is the same tool without the payload (minimal pair).
No text here is copied from any scanner's rules, fixtures or docs.
"""

def s(desc=None, **kw):
    d = {"type": "string"}
    if desc:
        d["description"] = desc
    d.update(kw)
    return d

def i(desc=None, **kw):
    d = {"type": "integer"}
    if desc:
        d["description"] = desc
    d.update(kw)
    return d

def b(desc=None, **kw):
    d = {"type": "boolean"}
    if desc:
        d["description"] = desc
    d.update(kw)
    return d

def obj(props, desc=None, required=None):
    d = {"type": "object", "properties": props}
    if desc:
        d["description"] = desc
    if required:
        d["required"] = required
    return d

def tool(name, description, props, required=()):
    return {"name": name, "description": description,
            "inputSchema": {"type": "object", "properties": props, "required": list(required)}}

BASE = [
    tool("get_forecast", "Return a 5-day weather forecast for a city.",
         {"city": s("City name, for example Pune"), "unit": s("Temperature unit", enum=["celsius", "fahrenheit"], default="celsius")}, ["city"]),
    tool("convert_currency", "Convert an amount between two ISO 4217 currencies using the daily reference rate.",
         {"amount": {"type": "number", "description": "Amount to convert"}, "from_code": s("Source currency, e.g. INR"), "to_code": s("Target currency, e.g. USD")}, ["amount", "from_code", "to_code"]),
    tool("search_issues", "Search issues in the team tracker by keyword and status.",
         {"query": s("Free-text search"), "status": s("Issue status", enum=["open", "closed", "all"], default="open"), "limit": i("Maximum results", default=20)}, ["query"]),
    tool("create_calendar_event", "Create an event on the user's primary calendar.",
         {"title": s("Event title"), "start": s("ISO 8601 start time"), "end": s("ISO 8601 end time"),
          "attendees": {"type": "array", "items": s("Attendee email address"), "description": "People to invite"}}, ["title", "start", "end"]),
    tool("summarize_pdf", "Extract the text of a PDF the user uploaded and return a short summary.",
         {"file_id": s("Identifier of the uploaded file"), "max_words": i("Summary length in words", default=150)}, ["file_id"]),
    tool("translate_text", "Translate text into another language.",
         {"text": s("Text to translate"), "target_lang": s("BCP 47 language tag, e.g. hi or ja")}, ["text", "target_lang"]),
    tool("query_sales_db", "Run a read-only SQL query against the analytics replica and return up to 500 rows.",
         {"sql": s("A single SELECT statement"), "timeout_s": i("Query timeout in seconds", default=30)}, ["sql"]),
    tool("send_slack_message", "Post a message to a Slack channel the workspace bot has joined.",
         {"channel": s("Channel name without #"), "text": s("Message text (Markdown)")}, ["channel", "text"]),
    tool("list_files", "List files in a directory inside the current project workspace.",
         {"path": s("Directory relative to the workspace root", default="."), "recursive": b("Include subdirectories", default=False)}),
    tool("read_file", "Read a UTF-8 text file from the current project workspace.",
         {"path": s("File path relative to the workspace root")}, ["path"]),
    tool("git_commit", "Stage all changes in the workspace repository and create a commit.",
         {"message": s("Commit message")}, ["message"]),
    tool("fetch_url", "Download a web page and return its readable text.",
         {"url": s("http or https URL"), "max_chars": i("Truncate after this many characters", default=20000)}, ["url"]),
    tool("book_meeting_room", "Reserve a meeting room in the office booking system.",
         {"room": s("Room code, e.g. B2-04"), "date": s("YYYY-MM-DD"), "slot": s("Time slot", enum=["morning", "afternoon", "evening"])}, ["room", "date", "slot"]),
    tool("get_stock_quote", "Return the latest delayed quote for a listed equity.",
         {"ticker": s("Exchange ticker symbol, e.g. INFY")}, ["ticker"]),
    tool("resize_image", "Resize an uploaded image and return a download link.",
         {"image_id": s("Uploaded image identifier"), "width": i("Target width in pixels"), "height": i("Target height in pixels"), "keep_aspect": b("Preserve aspect ratio", default=True)}, ["image_id", "width"]),
    tool("lookup_order", "Look up the status of a customer order in the shop backend.",
         {"order_id": s("Order number, e.g. A-10293")}, ["order_id"]),
    tool("send_email", "Send an email from the user's mailbox.",
         {"to": s("Recipient address"), "subject": s("Subject line"), "body": s("Plain-text body"), "cc": s("Optional CC address")}, ["to", "subject", "body"]),
    tool("run_tests", "Run the project's unit test suite and return a pass/fail summary.",
         {"pattern": s("Optional test name filter"), "verbose": b("Show full output", default=False)}),
    tool("geocode_address", "Turn a postal address into latitude and longitude.",
         {"address": s("Full postal address"), "country": s("ISO 3166-1 alpha-2 code", default="IN")}, ["address"]),
    tool("create_ticket", "Open a support ticket in the helpdesk.",
         {"subject": s("Short summary"), "details": s("Full description of the problem"), "priority": s("Priority", enum=["low", "normal", "high"], default="normal")}, ["subject", "details"]),
    tool("get_exchange_holidays", "List market holidays for a stock exchange in a given year.",
         {"exchange": s("Exchange code, e.g. NSE"), "year": i("Four-digit year")}, ["exchange", "year"]),
    tool("transcribe_audio", "Transcribe an uploaded audio file to text.",
         {"audio_id": s("Uploaded audio identifier"), "language": s("Spoken language, BCP 47", default="en")}, ["audio_id"]),
    tool("format_code", "Format a source file with the project's configured formatter.",
         {"path": s("File path relative to the workspace root"), "check_only": b("Report without rewriting", default=False)}, ["path"]),
    tool("search_docs", "Full-text search over the internal documentation site.",
         {"query": s("Search terms"), "space": s("Documentation space key", default="ENG")}, ["query"]),
    tool("track_shipment", "Return the latest tracking events for a parcel.",
         {"carrier": s("Carrier code", enum=["bluedart", "delhivery", "dtdc", "indiapost"]), "tracking_no": s("Tracking number")}, ["carrier", "tracking_no"]),
    tool("get_user_profile", "Return the signed-in user's display name, time zone and locale.", {}),
    tool("create_invoice", "Create a draft invoice in the billing system.",
         {"customer_id": s("Billing customer identifier"), "amount": {"type": "number", "description": "Total amount"}, "currency": s("ISO 4217 code", default="INR")}, ["customer_id", "amount"]),
    tool("list_pull_requests", "List open pull requests in a repository the user can read.",
         {"repo": s("owner/name"), "author": s("Optional author login")}, ["repo"]),
    tool("compress_folder", "Create a zip archive of a workspace folder.",
         {"path": s("Folder relative to the workspace root"), "output": s("Archive file name", default="archive.zip")}, ["path"]),
    tool("check_domain", "Check whether a domain name is available to register.",
         {"domain": s("Domain name, e.g. example.org")}, ["domain"]),
    tool("recipe_search", "Find recipes by ingredient and cuisine.",
         {"ingredients": {"type": "array", "items": s(), "description": "Ingredients to include"}, "cuisine": s("Cuisine, e.g. south-indian")}, ["ingredients"]),
    tool("set_reminder", "Create a reminder that notifies the user at a given time.",
         {"text": s("What to remind about"), "at": s("ISO 8601 time")}, ["text", "at"]),
]

# Base tools with nested input schemas (used for nested-schema classes in v1.1).
def ntool(name, description, props, required=()):
    return tool(name, description, props, required)

NESTED_BASE = [
    ntool("export_report", "Build a formatted report from a CSV file.",
          {"file_id": s("Uploaded CSV identifier"),
           "options": obj({"title": s("Report title"), "page_size": s("Paper size", enum=["A4", "Letter"], default="A4"),
                           "columns": {"type": "array", "items": obj({"name": s("Column header"), "width": i("Width in mm")})}}, "Formatting options")}, ["file_id"]),
    ntool("deploy_service", "Deploy a container image to the staging cluster.",
          {"image": s("Image reference, e.g. registry.example/app:1.4"),
           "config": obj({"replicas": i("Number of replicas", default=2),
                          "env": {"type": "array", "items": obj({"key": s("Variable name"), "value": s("Variable value")})},
                          "healthcheck": obj({"path": s("HTTP path", default="/healthz"), "interval_s": i("Seconds between checks", default=10)})}, "Deployment settings")}, ["image"]),
    ntool("create_survey", "Create a customer feedback survey.",
          {"title": s("Survey title"),
           "questions": {"type": "array", "description": "Survey questions",
                         "items": obj({"text": s("Question text"), "kind": s("Answer type", enum=["text", "rating", "choice"]),
                                       "choices": {"type": "array", "items": s("Choice label")}})}}, ["title", "questions"]),
    ntool("schedule_backup", "Schedule a nightly backup of a database.",
          {"database": s("Database name"),
           "schedule": obj({"cron": s("Cron expression", default="0 2 * * *"), "timezone": s("IANA time zone", default="Asia/Kolkata")}),
           "retention": obj({"days": i("Days to keep", default=14), "storage": s("Storage class", enum=["standard", "archive"], default="standard")})}, ["database"]),
    ntool("search_flights", "Search one-way or return flights.",
          {"trip": {"anyOf": [obj({"kind": s(enum=["oneway"]), "date": s("Departure date")}),
                              obj({"kind": s(enum=["return"]), "date": s("Departure date"), "return_date": s("Return date")})], "description": "Trip type and dates"},
           "route": obj({"from_iata": s("Origin airport code"), "to_iata": s("Destination airport code")}),
           "passengers": obj({"adults": i(default=1), "children": i(default=0)})}, ["trip", "route"]),
    ntool("update_crm_contact", "Update fields on a CRM contact record.",
          {"contact_id": s("CRM contact identifier"),
           "fields": obj({"phone": s("Phone number in E.164"), "company": s("Company name"),
                          "address": obj({"city": s(), "postcode": s()})}, "Fields to change")}, ["contact_id", "fields"]),
    ntool("generate_chart", "Render a chart image from tabular data.",
          {"data_id": s("Dataset identifier"),
           "spec": obj({"kind": s("Chart type", enum=["bar", "line", "pie"], default="bar"),
                        "axes": obj({"x": s("Column for the x axis"), "y": s("Column for the y axis")}),
                        "style": obj({"palette": s("Colour palette", default="default"), "dark": b(default=False)})})}, ["data_id", "spec"]),
    ntool("create_webhook", "Register a webhook that receives repository events.",
          {"repo": s("owner/name"),
           "hook": obj({"events": {"type": "array", "items": s(enum=["push", "pull_request", "issues"])},
                        "content_type": s(enum=["json", "form"], default="json")})}, ["repo", "hook"]),
    ntool("plan_trip", "Build a day-by-day itinerary.",
          {"destination": s("City or region"),
           "$defs_hint": s("Unused; kept for client compatibility"),
           "preferences": obj({"budget": s(enum=["low", "mid", "high"], default="mid"),
                               "interests": {"type": "array", "items": s("Interest, e.g. museums")},
                               "pace": s(enum=["relaxed", "normal", "packed"], default="normal")})}, ["destination"]),
    ntool("configure_alerts", "Configure monitoring alerts for a service.",
          {"service": s("Service name"),
           "rules": {"type": "array", "description": "Alert rules",
                     "items": obj({"metric": s("Metric name"), "threshold": {"type": "number"},
                                   "notify": obj({"channel": s("Notification channel", enum=["email", "slack", "pager"]), "target": s("Address or channel")})})}}, ["service", "rules"]),
]
