
import ipaddress
import socket
import json
from datetime import datetime, timezone
from urllib.parse import urlparse, urljoin

import requests
from bs4 import BeautifulSoup
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, HttpUrl


app = FastAPI(title="Key2Biz AEO/GEO Audit API")

# Frontend access
app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://127.0.0.1:5500",
        "http://localhost:5500"
    ],
    allow_credentials=False,
    allow_methods=["POST", "GET"],
    allow_headers=["Content-Type"]
)

HEADERS = {
    "User-Agent": "Key2BizAuditBot/1.0 (+https://key2biz.com)"
}

TIMEOUT = 12


class AuditRequest(BaseModel):
    url: HttpUrl


# -----------------------------------------
# SECURITY: Validate public website URLs
# -----------------------------------------

def validate_public_url(url):

    parsed = urlparse(url)

    if parsed.scheme not in ("http", "https"):
        raise ValueError("Only HTTP and HTTPS websites are supported.")

    hostname = parsed.hostname

    if not hostname:
        raise ValueError("Invalid hostname.")

    if hostname.lower() in ("localhost",):
        raise ValueError("Localhost URLs are not allowed.")

    try:
        addresses = socket.getaddrinfo(
            hostname,
            parsed.port or (443 if parsed.scheme == "https" else 80),
            type=socket.SOCK_STREAM
        )

        if not addresses:
            raise ValueError("Unable to resolve website.")

        for address in addresses:
            ip = ipaddress.ip_address(address[4][0])

            if not ip.is_global:
                raise ValueError("Private or restricted IP addresses are not allowed.")

    except socket.gaierror:
        raise ValueError("Website hostname could not be resolved.")

    return True


# -----------------------------------------
# Fetch website safely
# -----------------------------------------

def fetch_page(url):

    current_url = str(url)

    for _ in range(4):

        validate_public_url(current_url)

        try:
            response = requests.get(
                current_url,
                headers=HEADERS,
                timeout=TIMEOUT,
                allow_redirects=False,
                stream=True
            )

            if response.is_redirect or response.is_permanent_redirect:
                location = response.headers.get("Location")
                response.close()

                if not location:
                    raise ValueError("Invalid redirect.")

                current_url = urljoin(current_url, location)
                continue

            if response.status_code >= 400:
                response.close()
                raise ValueError(
                    f"Website returned HTTP {response.status_code}."
                )

            content_type = response.headers.get("Content-Type", "")

            if "text/html" not in content_type.lower():
                response.close()
                raise ValueError("The URL does not return an HTML webpage.")

            content = response.raw.read(2_000_001)
            response.close()

            if len(content) > 2_000_000:
                raise ValueError("Website HTML exceeds the 2 MB limit.")

            encoding = response.encoding or "utf-8"

            return (
                content.decode(encoding, errors="replace"),
                current_url,
                response.headers
            )

        except requests.RequestException:
            raise ValueError("Unable to connect to the website.")

    raise ValueError("Too many website redirects.")


# -----------------------------------------
# Fetch website resources
# -----------------------------------------

def fetch_resource(base_url, path):

    target = urljoin(base_url, path)

    # Resources must remain on the same origin.
    base = urlparse(base_url)
    resource = urlparse(target)

    if (
        resource.scheme != base.scheme
        or resource.hostname != base.hostname
        or resource.port != base.port
    ):
        return None

    try:
        validate_public_url(target)

        response = requests.get(
            target,
            headers=HEADERS,
            timeout=8,
            allow_redirects=False,
            stream=True
        )

        if response.status_code == 200:
            content = response.raw.read(500_001)
            response.close()

            if len(content) <= 500_000:
                return content.decode("utf-8", errors="replace")

        response.close()

    except (requests.RequestException, ValueError):
        pass

    return None


# -----------------------------------------
# Audit helper functions
# -----------------------------------------

def check(name, passed, explanation, recommendation=None):

    return {
        "name": name,
        "status": "pass" if passed else "warning",
        "explanation": explanation,
        "recommendation": recommendation or (
            "Maintain this optimization."
            if passed else
            "Review and improve this area."
        )
    }


def calculate_score(checks):

    if not checks:
        return 0

    points = {
        "pass": 100,
        "warning": 50,
        "fail": 0
    }

    total = sum(
        points.get(item["status"], 0)
        for item in checks
    )

    return round(total / len(checks))


def average(scores):

    values = [v for v in scores if v is not None]

    return round(sum(values) / len(values)) if values else 0


# -----------------------------------------
# Main audit engine
# -----------------------------------------

def analyze_website(url):

    html, final_url, response_headers = fetch_page(url)

    soup = BeautifulSoup(html, "lxml")

    base_url = final_url.rstrip("/")

    # Basic HTML information
    title = soup.title.get_text(" ", strip=True) if soup.title else ""

    description_tag = soup.find(
        "meta",
        attrs={"name": lambda x: x and x.lower() == "description"}
    )

    description = (
        description_tag.get("content", "").strip()
        if description_tag else ""
    )

    headings = {
        f"h{i}": soup.find_all(f"h{i}")
        for i in range(1, 7)
    }

    text = soup.get_text(" ", strip=True)

    word_count = len(text.split())

    questions = [
        h.get_text(" ", strip=True)
        for h in soup.find_all(["h1", "h2", "h3", "h4"])
        if "?" in h.get_text()
    ]

    # FAQ detection
    faq_keywords = ["faq", "frequently asked", "common questions"]

    faq_present = (
        any(
            keyword in text.lower()
            for keyword in faq_keywords
        )
        or bool(soup.find(attrs={"itemtype": lambda x: x and "FAQPage" in x}))
    )

    # Question-answer readiness
    direct_answers = len(
        soup.find_all(["p", "li"])
    )

    # Structured data
    jsonld_scripts = soup.find_all(
        "script",
        attrs={"type": "application/ld+json"}
    )

    structured_data = []

    for script in jsonld_scripts:
        try:
            data = json.loads(script.string or script.get_text())
            structured_data.append(data)
        except (json.JSONDecodeError, TypeError):
            pass

    schema_types = []

    def extract_types(data):

        if isinstance(data, dict):
            if "@type" in data:
                types = data["@type"]

                if isinstance(types, list):
                    schema_types.extend(types)
                else:
                    schema_types.append(types)

            for value in data.values():
                extract_types(value)

        elif isinstance(data, list):
            for item in data:
                extract_types(item)

    for item in structured_data:
        extract_types(item)

    schema_present = bool(structured_data)

    # Author information
    author = (
        soup.find("meta", attrs={"name": "author"})
        or soup.find("meta", attrs={"property": "article:author"})
    )

    author_present = bool(author)

    # Organization information
    organization_present = any(
        str(item).lower() in [
            "organization",
            "localbusiness",
            "corporation",
            "professionalservice"
        ]
        for item in schema_types
    )

    # Links
    links = soup.find_all("a", href=True)

    external_links = [
        link for link in links
        if urlparse(urljoin(base_url + "/", link["href"])).hostname
        not in (None, urlparse(base_url).hostname)
    ]

    # Robots and sitemap
    robots = fetch_resource(base_url + "/", "/robots.txt")

    sitemap = fetch_resource(base_url + "/", "/sitemap.xml")

    # llms.txt
    llms = fetch_resource(base_url + "/", "/llms.txt")

    # Canonical URL
    canonical = soup.find(
        "link",
        rel=lambda x: x and "canonical" in x
    )

    canonical_present = bool(canonical and canonical.get("href"))

    # HTTPS
    https = urlparse(final_url).scheme == "https"

    # Mobile viewport
    viewport = soup.find(
        "meta",
        attrs={"name": lambda x: x and x.lower() == "viewport"}
    )

    # Image accessibility
    images = soup.find_all("img")

    missing_alt = [
        image for image in images
        if image.get("alt") is None
    ]

    # Content structure
    clear_headings = bool(headings["h1"] and headings["h2"])

    faq_check = check(
        "FAQ content availability",
        faq_present,
        "FAQ-related content was found." if faq_present
        else "No clear FAQ content was detected.",
        "Add relevant frequently asked questions with concise answers."
    )

    question_check = check(
        "Question-based headings",
        bool(questions),
        f"Found {len(questions)} question-based headings.",
        "Use natural-language questions as relevant section headings."
    )

    answer_check = check(
        "Direct answer availability",
        direct_answers >= 3,
        f"Found {direct_answers} paragraph and list elements.",
        "Provide clear answers immediately below important headings."
    )

    snippet_check = check(
        "Featured snippet readiness",
        word_count >= 300 and clear_headings,
        "Content structure and length provide basic snippet signals.",
        "Add concise definitions, ordered lists and useful tables."
    )

    concise_check = check(
        "Clear and concise answers",
        word_count >= 100,
        f"Detected approximately {word_count} words on the page.",
        "Provide useful, clearly structured explanations."
    )

    conversational_check = check(
        "Conversational search optimization",
        bool(questions),
        "Question-based content detected." if questions
        else "Few conversational question signals detected.",
        "Address questions customers naturally ask."
    )

    aeo_checks = [
        faq_check,
        question_check,
        answer_check,
        snippet_check,
        concise_check,
        conversational_check
    ]

    # GEO checks
    geo_checks = [
        check(
            "Entity clarity",
            organization_present,
            "Organization or business structured data detected."
            if organization_present else
            "Organization or business schema was not detected.",
            "Add accurate Organization or LocalBusiness structured data."
        ),
        check(
            "Brand information consistency",
            bool(title and description),
            "Page title and description are available."
            if title and description else
            "Some important brand metadata is missing.",
            "Maintain consistent brand and business information."
        ),
        check(
            "Author credibility signals",
            author_present,
            "An author metadata field was detected."
            if author_present else
            "No author metadata was detected.",
            "Add author names, biographies and expertise information."
        ),
        check(
            "Trust and authority signals",
            https and bool(external_links),
            "HTTPS and external references were detected."
            if https and external_links else
            "Some basic trust signals are missing.",
            "Use HTTPS and provide relevant, verifiable references."
        ),
        check(
            "Citation-friendly content",
            bool(headings["h2"]) and word_count >= 100,
            "Structured content was detected."
            if headings["h2"] and word_count >= 100 else
            "Content could be more structured.",
            "Use descriptive headings and self-contained factual statements."
        ),
        check(
            "Factual content structure",
            clear_headings,
            "H1 and H2 headings are present."
            if clear_headings else
            "A clear heading hierarchy was not detected.",
            "Organize content using descriptive heading levels."
        ),
        check(
            "Statistics and supporting evidence",
            len(external_links) >= 2,
            f"Detected {len(external_links)} external links.",
            "Add relevant statistics and link to reliable sources."
        )
    ]

    # Technical checks
    technical_checks = [
        check(
            "robots.txt availability",
            robots is not None,
            "robots.txt is accessible." if robots is not None
            else "robots.txt was not found or accessible.",
            "Create a robots.txt file with appropriate crawler rules."
        ),
        check(
            "XML sitemap availability",
            sitemap is not None and "<urlset" in sitemap.lower(),
            "An XML sitemap was detected." if sitemap
            else "An XML sitemap was not detected.",
            "Create and submit a valid XML sitemap."
        ),
        check(
            "llms.txt availability",
            llms is not None,
            "llms.txt is accessible." if llms is not None
            else "No llms.txt file was detected.",
            "Consider publishing llms.txt as an optional emerging convention."
        ),
        check(
            "Schema markup",
            schema_present,
            f"Detected schema types: {', '.join(map(str, schema_types[:5]))}"
            if schema_present else
            "No valid JSON-LD structured data was detected.",
            "Add valid structured data matching visible page content."
        ),
        check(
            "Meta title and description",
            bool(title and description),
            "Both title and meta description are present."
            if title and description else
            "Title or meta description is missing.",
            "Add a descriptive page title and meta description."
        ),
        check(
            "Canonical URL",
            canonical_present,
            "Canonical URL tag is present." if canonical_present
            else "Canonical URL tag was not detected.",
            "Add an appropriate canonical link element."
        ),
        check(
            "HTTPS availability",
            https,
            "Website uses HTTPS." if https
            else "Website is not using HTTPS.",
            "Configure a valid SSL certificate and HTTPS."
        ),
        check(
            "Mobile-friendly viewport",
            bool(viewport),
            "Viewport meta tag is present." if viewport
            else "Viewport meta tag is missing.",
            "Add a responsive viewport meta tag."
        )
    ]

    # Metric calculations
    metrics = {
        "ai_crawlability": calculate_score([
            check("robots", robots is not None, ""),
            check("sitemap", sitemap is not None, ""),
            check("https", https, "")
        ]),

        "structured_data": calculate_score([
            check("schema", schema_present, ""),
            check("organization", organization_present, "")
        ]),

        "content_quality": calculate_score([
            concise_check,
            check("headings", clear_headings, ""),
            check("evidence", len(external_links) >= 2, "")
        ]),

        "answer_readiness": calculate_score(aeo_checks),

        "entity_optimization": calculate_score([
            geo_checks[0],
            geo_checks[1],
            geo_checks[2]
        ]),

        "technical_seo": calculate_score(technical_checks)
    }

    # Overall score
    overall_score = average(list(metrics.values()))

    if overall_score >= 85:
        summary = "Excellent foundation. Continue improving content quality and maintaining technical signals."
    elif overall_score >= 70:
        summary = "Good foundation. Some improvements can strengthen your AI search readiness."
    elif overall_score >= 50:
        summary = "Your website needs improvement in several AEO/GEO optimization areas."
    else:
        summary = "Your website has important optimization gaps. Start with technical SEO and content structure."

    # Recommendations
    recommendations = []

    for group in [aeo_checks, geo_checks, technical_checks]:

        for item in group:

            if item["status"] != "pass":

                priority = (
                    "high" if item["name"] in [
                        "HTTPS availability",
                        "Meta title and description",
                        "Schema markup",
                        "Organization information"
                    ] else "medium"
                )

                recommendations.append({
                    "priority": priority,
                    "issue": item["name"],
                    "why": item["explanation"],
                    "solution": item["recommendation"]
                })

    # Optional low priority suggestion
    if llms is None:
        recommendations.append({
            "priority": "low",
            "issue": "llms.txt not detected",
            "why": "Some tools may use this optional convention to discover useful website information.",
            "solution": "Consider creating a concise llms.txt file."
        })

    # Estimated platform readiness.
    # These are NOT direct platform tests.
    platforms = {
        "chatgpt": average([
            metrics["ai_crawlability"],
            metrics["content_quality"],
            metrics["answer_readiness"]
        ]),
        "google_ai": average([
            metrics["structured_data"],
            metrics["content_quality"],
            metrics["technical_seo"]
        ]),
        "perplexity": average([
            metrics["ai_crawlability"],
            metrics["content_quality"],
            metrics["entity_optimization"]
        ]),
        "copilot": average([
            metrics["ai_crawlability"],
            metrics["technical_seo"],
            metrics["content_quality"]
        ]),
        "gemini": average([
            metrics["structured_data"],
            metrics["entity_optimization"],
            metrics["answer_readiness"]
        ])
    }

    return {
        "url": final_url,
        "audited_at": datetime.now(timezone.utc).isoformat(),
        "overall_score": overall_score,
        "summary": summary,
        "metrics": metrics,
        "checks": {
            "aeo": aeo_checks,
            "geo": geo_checks,
            "technical": technical_checks
        },
        "platforms": platforms,
        "recommendations": recommendations
    }


# -----------------------------------------
# API ROUTES
# -----------------------------------------

@app.get("/")
def home():

    return {
        "message": "Key2Biz AEO/GEO Audit API is running!",
        "status": "success"
    }


@app.post("/api/aeo-geo-audit")
def audit(request: AuditRequest):

    try:

        url = str(request.url)

        validate_public_url(url)

        result = analyze_website(url)

        return result

    except ValueError as error:

        raise HTTPException(
            status_code=400,
            detail=str(error)
        )

    except requests.Timeout:

        raise HTTPException(
            status_code=504,
            detail="Website connection timed out."
        )

    except Exception:

        raise HTTPException(
            status_code=500,
            detail="An unexpected error occurred during the website audit."
        )

