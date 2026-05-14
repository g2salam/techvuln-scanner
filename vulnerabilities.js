// Bundled vulnerability database. This is a *snapshot* — for serious work,
// cross-check with NVD (https://nvd.nist.gov) and the vendor advisories.
//
// Each entry: { fixedIn?, lt?, gte?, lte?, gt?, eq?, severity, id, summary, url }
// A finding matches if the detected version satisfies all the bounds present.
const VULN_DB = {
  jquery: [
    {
      lt: "1.9.0",
      severity: "medium",
      id: "CVE-2012-6708",
      summary: "Selector parsing treats text starting with '<' as HTML, enabling XSS via $().",
      url: "https://nvd.nist.gov/vuln/detail/CVE-2012-6708"
    },
    {
      lt: "3.0.0",
      severity: "medium",
      id: "CVE-2015-9251",
      summary: "Cross-domain ajax requests can execute returned text/javascript responses (XSS).",
      url: "https://nvd.nist.gov/vuln/detail/CVE-2015-9251"
    },
    {
      lt: "3.4.0",
      severity: "medium",
      id: "CVE-2019-11358",
      summary: "Prototype pollution via jQuery.extend(true, {}, ...).",
      url: "https://nvd.nist.gov/vuln/detail/CVE-2019-11358"
    },
    {
      lt: "3.5.0",
      severity: "medium",
      id: "CVE-2020-11022",
      summary: "XSS in HTML containing <option> elements passed to DOM manipulation methods.",
      url: "https://nvd.nist.gov/vuln/detail/CVE-2020-11022"
    },
    {
      lt: "3.5.0",
      severity: "medium",
      id: "CVE-2020-11023",
      summary: "XSS via HTML containing <option> with non-html-like content.",
      url: "https://nvd.nist.gov/vuln/detail/CVE-2020-11023"
    }
  ],
  "jquery-ui": [
    {
      lt: "1.12.0",
      severity: "medium",
      id: "CVE-2016-7103",
      summary: "XSS in dialog closeText option.",
      url: "https://nvd.nist.gov/vuln/detail/CVE-2016-7103"
    },
    {
      lt: "1.13.0",
      severity: "medium",
      id: "CVE-2021-41182",
      summary: "XSS via the of option of .position().",
      url: "https://nvd.nist.gov/vuln/detail/CVE-2021-41182"
    }
  ],
  lodash: [
    {
      lt: "4.17.5",
      severity: "high",
      id: "CVE-2018-3721",
      summary: "Prototype pollution via _.defaultsDeep / _.merge / _.set.",
      url: "https://nvd.nist.gov/vuln/detail/CVE-2018-3721"
    },
    {
      lt: "4.17.12",
      severity: "high",
      id: "CVE-2019-10744",
      summary: "Prototype pollution in defaultsDeep allowing modification of Object.prototype.",
      url: "https://nvd.nist.gov/vuln/detail/CVE-2019-10744"
    },
    {
      lt: "4.17.21",
      severity: "high",
      id: "CVE-2021-23337",
      summary: "Command injection via _.template (template string).",
      url: "https://nvd.nist.gov/vuln/detail/CVE-2021-23337"
    }
  ],
  moment: [
    {
      lt: "2.19.3",
      severity: "low",
      id: "CVE-2017-18214",
      summary: "ReDoS in moment.duration with very long string input.",
      url: "https://nvd.nist.gov/vuln/detail/CVE-2017-18214"
    },
    {
      lt: "2.29.2",
      severity: "high",
      id: "CVE-2022-24785",
      summary: "Path traversal via locale name in Node usage of moment.",
      url: "https://nvd.nist.gov/vuln/detail/CVE-2022-24785"
    },
    {
      lt: "2.29.4",
      severity: "high",
      id: "CVE-2022-31129",
      summary: "ReDoS in rfc2822 parsing.",
      url: "https://nvd.nist.gov/vuln/detail/CVE-2022-31129"
    }
  ],
  handlebars: [
    {
      lt: "4.7.7",
      severity: "high",
      id: "CVE-2021-23369",
      summary: "Prototype pollution / RCE when compiling templates with strict:false.",
      url: "https://nvd.nist.gov/vuln/detail/CVE-2021-23369"
    }
  ],
  bootstrap: [
    {
      lt: "3.4.0",
      severity: "medium",
      id: "CVE-2018-14041",
      summary: "XSS in data-target of scrollspy.",
      url: "https://nvd.nist.gov/vuln/detail/CVE-2018-14041"
    },
    {
      lt: "4.3.1",
      severity: "medium",
      id: "CVE-2019-8331",
      summary: "XSS in tooltip / popover data-template attribute.",
      url: "https://nvd.nist.gov/vuln/detail/CVE-2019-8331"
    }
  ],
  angularjs: [
    {
      lt: "1.8.0",
      severity: "high",
      id: "AngularJS-EOL",
      summary: "AngularJS (1.x) reached end-of-life in Jan 2022. No further security patches.",
      url: "https://docs.angularjs.org/misc/version-support-status"
    },
    {
      lt: "1.6.3",
      severity: "medium",
      id: "CVE-2017-1000425",
      summary: "XSS via $sanitize with crafted SVG content.",
      url: "https://nvd.nist.gov/vuln/detail/CVE-2017-1000425"
    }
  ],
  vue: [
    {
      gte: "2.0.0",
      lt: "3.0.0",
      severity: "info",
      id: "Vue2-EOL",
      summary: "Vue 2 reached end-of-life on 2023-12-31. Plan migration to Vue 3.",
      url: "https://v2.vuejs.org/lts/"
    }
  ],
  nextjs: [
    {
      lt: "12.0.5",
      severity: "high",
      id: "CVE-2021-43803",
      summary: "Path traversal via crafted requests to _next/image.",
      url: "https://nvd.nist.gov/vuln/detail/CVE-2021-43803"
    },
    {
      lt: "13.5.0",
      severity: "high",
      id: "CVE-2023-46298",
      summary: "Cache poisoning in image optimization.",
      url: "https://nvd.nist.gov/vuln/detail/CVE-2023-46298"
    }
  ],
  wordpress: [
    {
      lt: "5.8.3",
      severity: "high",
      id: "CVE-2022-21661",
      summary: "SQL injection via WP_Query and WP_Meta_Query.",
      url: "https://nvd.nist.gov/vuln/detail/CVE-2022-21661"
    },
    {
      lt: "6.0.3",
      severity: "high",
      id: "WP-Multiple-2022",
      summary: "Bundled patches for multiple XSS / SQLi / open-redirect issues.",
      url: "https://wordpress.org/news/2022/10/wordpress-6-0-3-security-release/"
    }
  ],
  drupal: [
    {
      lt: "7.58",
      severity: "critical",
      id: "CVE-2018-7600",
      summary: "Drupalgeddon2 — unauthenticated RCE via form rendering.",
      url: "https://nvd.nist.gov/vuln/detail/CVE-2018-7600"
    }
  ],
  php: [
    {
      lt: "7.4.0",
      severity: "high",
      id: "PHP-EOL",
      summary: "PHP <7.4 is end-of-life and receives no security updates.",
      url: "https://www.php.net/supported-versions.php"
    },
    {
      lt: "8.1.0",
      severity: "medium",
      id: "PHP-EOL-soft",
      summary: "PHP versions before 8.1 are out of active support. Plan an upgrade.",
      url: "https://www.php.net/supported-versions.php"
    }
  ],
  nginx: [
    {
      lt: "1.20.1",
      severity: "high",
      id: "CVE-2021-23017",
      summary: "DNS resolver off-by-one allowing 1-byte memory overwrite.",
      url: "https://nvd.nist.gov/vuln/detail/CVE-2021-23017"
    }
  ],
  apache: [
    {
      gte: "2.4.49",
      lt: "2.4.51",
      severity: "critical",
      id: "CVE-2021-41773",
      summary: "Path traversal and RCE in mod_cgi configurations.",
      url: "https://nvd.nist.gov/vuln/detail/CVE-2021-41773"
    },
    {
      gte: "2.4.0",
      lt: "2.4.55",
      severity: "medium",
      id: "Apache-old",
      summary: "Numerous CVEs patched up to 2.4.55. Upgrade strongly recommended.",
      url: "https://httpd.apache.org/security/vulnerabilities_24.html"
    }
  ],
  iis: [
    {
      lt: "10.0",
      severity: "medium",
      id: "IIS-old",
      summary: "Pre-IIS 10 versions are tied to legacy Windows releases nearing or past EOL.",
      url: "https://learn.microsoft.com/en-us/lifecycle/products/internet-information-services-iis"
    }
  ],
  tomcat: [
    {
      lt: "9.0.65",
      severity: "high",
      id: "CVE-2022-34305",
      summary: "Stored XSS in Tomcat example apps; multiple other CVEs in older 9.x.",
      url: "https://nvd.nist.gov/vuln/detail/CVE-2022-34305"
    }
  ],
  aspnet: [
    {
      lt: "4.8",
      severity: "medium",
      id: "ASPNET-old",
      summary: "ASP.NET Framework <4.8 should be reviewed against Microsoft security bulletins.",
      url: "https://dotnet.microsoft.com/en-us/platform/support/policy/dotnet-framework"
    }
  ],
  sentry: [
    {
      lt: "7.0.0",
      severity: "info",
      id: "Sentry-old-major",
      summary: "Sentry SDK <7.x is unmaintained; upgrade for current bug + perf fixes.",
      url: "https://github.com/getsentry/sentry-javascript/releases"
    }
  ],
  jenkins: [
    {
      lt: "2.401.0",
      severity: "high",
      id: "Jenkins-EOL-LTS",
      summary: "Jenkins LTS prior to 2.401 is end-of-life; many critical CVEs apply.",
      url: "https://www.jenkins.io/security/advisories/"
    }
  ],
  grafana: [
    {
      lt: "8.3.1",
      severity: "high",
      id: "CVE-2021-43798",
      summary: "Path traversal in Grafana plugin handler allowing arbitrary file read.",
      url: "https://nvd.nist.gov/vuln/detail/CVE-2021-43798"
    }
  ],
  kibana: [
    {
      lt: "7.17.13",
      severity: "high",
      id: "Kibana-old",
      summary: "Older Kibana 7.x has multiple disclosed XSS and prototype pollution CVEs.",
      url: "https://discuss.elastic.co/c/announcements/security-announcements/31"
    }
  ]
};

// Generic best-practice hints emitted when a tech is detected but no version is known.
const NO_VERSION_HINTS = {
  jquery: "Version unknown — confirm it's ≥3.5.0 (XSS-safe selectors).",
  bootstrap: "Version unknown — confirm it's ≥4.3.1 or ≥5.x.",
  lodash: "Version unknown — confirm it's ≥4.17.21.",
  moment: "Version unknown — confirm it's ≥2.29.4; consider migrating to date-fns / Luxon.",
  angularjs: "AngularJS is end-of-life; migration to Angular (2+) is recommended.",
  wordpress: "Version unknown — keep core and plugins patched.",
  php: "Version unknown — older PHP is a frequent vulnerability source.",
  nginx: "Server version may be hidden; verify the deployed nginx is on a supported branch.",
  apache: "Server version may be hidden; verify Apache ≥2.4.55."
};

if (typeof module !== "undefined") {
  module.exports = { VULN_DB, NO_VERSION_HINTS };
}
