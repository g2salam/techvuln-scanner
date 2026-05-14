// Technology fingerprints. Each signature can match against:
//   headers:    { headerName: /regex/ }  (regex may capture version in group 1)
//   cookies:    /regex/                  (matched against any Set-Cookie value)
//   scriptSrc:  /regex/                  (matched against <script src>)
//   scriptText: /regex/                  (matched against inline <script> text content)
//   html:       /regex/                  (matched against page HTML)
//   meta:       { name: /regex/ }        (matched against <meta name=... content=...>)
//   global:     "path.to.global"         (dot-path on window; truthy => detected)
//   globalVersion: "path.to.version"     (dot-path on window; value used as version)
//
// `category` groups them in the popup. `cpe` is a short id used to look up vulns.
const SIGNATURES = [
  // --- JavaScript libraries -------------------------------------------------
  {
    cpe: "jquery",
    name: "jQuery",
    category: "JavaScript Library",
    scriptSrc: /jquery[.-](\d+\.\d+(?:\.\d+)?)(?:\.slim)?(?:\.min)?\.js/i,
    scriptText: /\/\*!\s*jQuery\s+(?:JavaScript\s+Library\s+)?v?(\d+\.\d+(?:\.\d+)?)/i,
    globalVersion: "jQuery.fn.jquery"
  },
  {
    cpe: "jquery-ui",
    name: "jQuery UI",
    category: "JavaScript Library",
    scriptSrc: /jquery[-.]ui[.-](\d+\.\d+(?:\.\d+)?)(?:\.min)?\.js/i,
    globalVersion: "jQuery.ui.version"
  },
  {
    cpe: "lodash",
    name: "Lodash",
    category: "JavaScript Library",
    scriptSrc: /lodash[.-](\d+\.\d+(?:\.\d+)?)(?:\.min)?\.js/i,
    scriptText: /\/\*!?\s*Lodash\s+v?(\d+\.\d+(?:\.\d+)?)/i,
    globalVersion: "_.VERSION"
  },
  {
    cpe: "moment",
    name: "Moment.js",
    category: "JavaScript Library",
    scriptSrc: /moment[.-](\d+\.\d+(?:\.\d+)?)(?:\.min)?\.js/i,
    globalVersion: "moment.version"
  },
  {
    cpe: "handlebars",
    name: "Handlebars",
    category: "JavaScript Library",
    scriptSrc: /handlebars[.-](\d+\.\d+(?:\.\d+)?)(?:\.min)?\.js/i,
    globalVersion: "Handlebars.VERSION"
  },
  {
    cpe: "dompurify",
    name: "DOMPurify",
    category: "JavaScript Library",
    globalVersion: "DOMPurify.version"
  },

  // --- Frontend frameworks --------------------------------------------------
  {
    cpe: "react",
    name: "React",
    category: "Frontend Framework",
    globalVersion: "React.version"
  },
  {
    cpe: "angularjs",
    name: "AngularJS (1.x)",
    category: "Frontend Framework",
    scriptSrc: /angular[.-](\d+\.\d+(?:\.\d+)?)(?:\.min)?\.js/i,
    globalVersion: "angular.version.full"
  },
  {
    cpe: "angular",
    name: "Angular (2+)",
    category: "Frontend Framework",
    html: /ng-version="([\d.]+)"/i
  },
  {
    cpe: "vue",
    name: "Vue.js",
    category: "Frontend Framework",
    scriptSrc: /vue[.-](\d+\.\d+(?:\.\d+)?)(?:\.min)?\.js/i,
    globalVersion: "Vue.version"
  },
  {
    cpe: "nextjs",
    name: "Next.js",
    category: "Frontend Framework",
    headers: { "x-powered-by": /^Next\.js(?:\s+(\d+\.\d+(?:\.\d+)?))?/i },
    html: /\/_next\/static\//i
  },
  {
    cpe: "nuxtjs",
    name: "Nuxt.js",
    category: "Frontend Framework",
    html: /<div id="__nuxt">|window\.__NUXT__/i
  },
  {
    cpe: "svelte",
    name: "Svelte",
    category: "Frontend Framework",
    scriptSrc: /svelte[.-](\d+\.\d+(?:\.\d+)?)/i
  },

  // --- CSS frameworks -------------------------------------------------------
  {
    cpe: "bootstrap",
    name: "Bootstrap",
    category: "CSS Framework",
    scriptSrc: /bootstrap[.-](\d+\.\d+(?:\.\d+)?)(?:\.min)?\.js/i,
    scriptText: /\*\s*Bootstrap\s+v?(\d+\.\d+(?:\.\d+)?)/i,
    html: /<!-- Bootstrap v?(\d+\.\d+(?:\.\d+)?) -->/i
  },
  {
    cpe: "tailwindcss",
    name: "Tailwind CSS",
    category: "CSS Framework",
    html: /tailwindcss|tw-/i
  },

  // --- CMS / Platforms ------------------------------------------------------
  {
    cpe: "wordpress",
    name: "WordPress",
    category: "CMS",
    meta: { generator: /WordPress(?:\s+(\d+\.\d+(?:\.\d+)?))?/i },
    html: /\/wp-content\/|\/wp-includes\//i
  },
  {
    cpe: "drupal",
    name: "Drupal",
    category: "CMS",
    meta: { generator: /Drupal(?:\s+(\d+(?:\.\d+)*))?/i },
    headers: { "x-generator": /Drupal(?:\s+(\d+(?:\.\d+)*))?/i }
  },
  {
    cpe: "joomla",
    name: "Joomla",
    category: "CMS",
    meta: { generator: /Joomla!?\s*-?\s*(\d+\.\d+(?:\.\d+)?)?/i }
  },
  {
    cpe: "magento",
    name: "Magento",
    category: "CMS",
    cookies: /X-Magento-/i,
    html: /Mage\.Cookies|var BLANK_URL\s*=/i
  },
  {
    cpe: "shopify",
    name: "Shopify",
    category: "CMS",
    headers: { "x-shopid": /.+/, "x-shopify-stage": /.+/ }
  },

  // --- Backend / language --------------------------------------------------
  {
    cpe: "php",
    name: "PHP",
    category: "Backend Language",
    headers: { "x-powered-by": /PHP\/(\d+\.\d+(?:\.\d+)?)/i },
    cookies: /PHPSESSID/
  },
  {
    cpe: "aspnet",
    name: "ASP.NET",
    category: "Backend Framework",
    headers: {
      "x-powered-by": /ASP\.NET/i,
      "x-aspnet-version": /(\d+\.\d+(?:\.\d+)?)/,
      "x-aspnetmvc-version": /(\d+\.\d+(?:\.\d+)?)/
    }
  },
  {
    cpe: "express",
    name: "Express.js",
    category: "Backend Framework",
    headers: { "x-powered-by": /^Express$/i }
  },
  {
    cpe: "django",
    name: "Django",
    category: "Backend Framework",
    cookies: /csrftoken|django_language/i
  },
  {
    cpe: "rails",
    name: "Ruby on Rails",
    category: "Backend Framework",
    headers: { "x-powered-by": /Phusion Passenger/i },
    cookies: /_rails_session|_session_id/i
  },
  {
    cpe: "laravel",
    name: "Laravel",
    category: "Backend Framework",
    cookies: /laravel_session|XSRF-TOKEN/i
  },

  // --- Web servers ----------------------------------------------------------
  {
    cpe: "nginx",
    name: "nginx",
    category: "Web Server",
    headers: { server: /nginx(?:\/(\d+\.\d+(?:\.\d+)?))?/i }
  },
  {
    cpe: "apache",
    name: "Apache httpd",
    category: "Web Server",
    headers: { server: /Apache(?:\/(\d+\.\d+(?:\.\d+)?))?/i }
  },
  {
    cpe: "iis",
    name: "Microsoft IIS",
    category: "Web Server",
    headers: { server: /Microsoft-IIS(?:\/(\d+\.\d+(?:\.\d+)?))?/i }
  },
  {
    cpe: "litespeed",
    name: "LiteSpeed",
    category: "Web Server",
    headers: { server: /LiteSpeed/i }
  },
  {
    cpe: "openresty",
    name: "OpenResty",
    category: "Web Server",
    headers: { server: /openresty(?:\/(\d+\.\d+(?:\.\d+)?))?/i }
  },
  {
    cpe: "tomcat",
    name: "Apache Tomcat",
    category: "Web Server",
    headers: { server: /Apache-Coyote|Tomcat(?:\/(\d+\.\d+(?:\.\d+)?))?/i }
  },

  // --- CDN / Edge -----------------------------------------------------------
  {
    cpe: "cloudflare",
    name: "Cloudflare",
    category: "CDN / Edge",
    headers: { server: /cloudflare/i, "cf-ray": /.+/ }
  },
  {
    cpe: "fastly",
    name: "Fastly",
    category: "CDN / Edge",
    headers: { "x-served-by": /cache-/, "x-fastly-request-id": /.+/ }
  },
  {
    cpe: "akamai",
    name: "Akamai",
    category: "CDN / Edge",
    headers: { "x-akamai-transformed": /.+/, server: /AkamaiGHost/i }
  },
  {
    cpe: "varnish",
    name: "Varnish",
    category: "CDN / Edge",
    headers: { "x-varnish": /.+/, via: /varnish/i }
  },

  // --- Analytics / Tag managers --------------------------------------------
  {
    cpe: "ga",
    name: "Google Analytics",
    category: "Analytics",
    scriptSrc: /google-analytics\.com\/(analytics|ga|gtag)\.js|googletagmanager\.com\/gtag/i
  },
  {
    cpe: "gtm",
    name: "Google Tag Manager",
    category: "Analytics",
    scriptSrc: /googletagmanager\.com\/gtm\.js/i
  },
  {
    cpe: "segment",
    name: "Segment",
    category: "Analytics",
    scriptSrc: /cdn\.segment\.(com|io)\/analytics\.js/i,
    global: "analytics"
  },
  {
    cpe: "mixpanel",
    name: "Mixpanel",
    category: "Analytics",
    scriptSrc: /cdn\.mxpnl\.com|cdn-(?:mxpnl|mixpanel)\.com/i,
    global: "mixpanel"
  },
  {
    cpe: "hotjar",
    name: "Hotjar",
    category: "Analytics",
    scriptSrc: /static\.hotjar\.com\/c\/hotjar-/i
  },
  {
    cpe: "amplitude",
    name: "Amplitude",
    category: "Analytics",
    scriptSrc: /cdn\.amplitude\.com\/libs\/amplitude-/i,
    global: "amplitude"
  },

  // --- Error tracking / observability --------------------------------------
  {
    cpe: "sentry",
    name: "Sentry",
    category: "Observability",
    scriptSrc: /browser\.sentry-cdn\.com|js\.sentry-cdn\.com/i,
    globalVersion: "Sentry.SDK_VERSION"
  },
  {
    cpe: "datadog-rum",
    name: "Datadog RUM",
    category: "Observability",
    scriptSrc: /datadoghq-browser-agent\.com|browser-intake-datadoghq\.com/i,
    global: "DD_RUM"
  },
  {
    cpe: "newrelic",
    name: "New Relic Browser",
    category: "Observability",
    scriptSrc: /js-agent\.newrelic\.com/i,
    global: "newrelic"
  },
  {
    cpe: "logrocket",
    name: "LogRocket",
    category: "Observability",
    scriptSrc: /cdn\.logrocket\.io|cdn\.lr-/i,
    global: "LogRocket"
  },

  // --- Payments / SaaS widgets ---------------------------------------------
  {
    cpe: "stripe",
    name: "Stripe.js",
    category: "Payments",
    scriptSrc: /js\.stripe\.com\/v(\d+)/i,
    global: "Stripe"
  },
  {
    cpe: "paypal",
    name: "PayPal JS SDK",
    category: "Payments",
    scriptSrc: /www\.paypal\.com\/sdk\/js/i,
    global: "paypal"
  },
  {
    cpe: "recaptcha",
    name: "Google reCAPTCHA",
    category: "Anti-bot",
    scriptSrc: /www\.google\.com\/recaptcha\/|www\.gstatic\.com\/recaptcha\//i
  },
  {
    cpe: "hcaptcha",
    name: "hCaptcha",
    category: "Anti-bot",
    scriptSrc: /js\.hcaptcha\.com\/1\/api\.js/i
  },
  {
    cpe: "cloudflare-turnstile",
    name: "Cloudflare Turnstile",
    category: "Anti-bot",
    scriptSrc: /challenges\.cloudflare\.com\/turnstile/i
  },
  {
    cpe: "algolia",
    name: "Algolia Search",
    category: "Search",
    scriptSrc: /cdn\.jsdelivr\.net\/npm\/algoliasearch|cdn\.jsdelivr\.net\/npm\/instantsearch/i,
    global: "algoliasearch"
  },
  {
    cpe: "intercom",
    name: "Intercom",
    category: "Support widget",
    scriptSrc: /widget\.intercom\.io\/widget/i,
    global: "Intercom"
  },
  {
    cpe: "zendesk-chat",
    name: "Zendesk Chat",
    category: "Support widget",
    scriptSrc: /static\.zdassets\.com\/ekr\/snippet\.js|v2\.zopim\.com/i
  },

  // --- Exposed dev / ops consoles ------------------------------------------
  {
    cpe: "jenkins",
    name: "Jenkins",
    category: "Exposed Console",
    headers: { "x-jenkins": /(\d+\.\d+(?:\.\d+)?)/, "x-hudson": /.+/ }
  },
  {
    cpe: "grafana",
    name: "Grafana",
    category: "Exposed Console",
    html: /<title>Grafana<\/title>|grafana_config\s*=/i
  },
  {
    cpe: "kibana",
    name: "Kibana",
    category: "Exposed Console",
    html: /<title>Kibana<\/title>|window\.__kbnInjectedMetadata__/i,
    headers: { "kbn-name": /.+/, "kbn-version": /(\d+\.\d+(?:\.\d+)?)/ }
  },
  {
    cpe: "phpmyadmin",
    name: "phpMyAdmin",
    category: "Exposed Console",
    html: /pma_servername|phpMyAdmin/i,
    cookies: /pma_lang|phpMyAdmin/i
  },
  {
    cpe: "gitlab",
    name: "GitLab",
    category: "Dev tool",
    headers: { "x-gitlab-meta": /.+/ },
    html: /<meta\s+content="GitLab"\s+name="application-name"/i
  },
  {
    cpe: "swagger-ui",
    name: "Swagger UI",
    category: "API Docs",
    html: /swagger-ui\.css|<div id="swagger-ui">/i,
    scriptSrc: /swagger-ui[.-](\d+\.\d+(?:\.\d+)?)/i
  }
];

// Exported via `var` so it works in both classic and ES module loads.
if (typeof module !== "undefined") module.exports = { SIGNATURES };
