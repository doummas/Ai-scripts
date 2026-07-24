                                                                                                                                                             
┌──(root㉿kali)-[/home/kali/.huntings/corporate.abercrombie.com]
└─# cat webrecon_report.json       
{
  "target": "https://corporate.abercrombie.com",
  "domain": "corporate.abercrombie.com",
  "timestamp": "2026-07-24 09:25:11",
  "server": {
    "Nginx": {
      "confidence": 1,
      "evidence": [
        "Server/Via header: nginx"
      ],
      "confidence_score": 15
    }
  },
  "frameworks": {
    "WordPress": {
      "confidence": 21,
      "evidence": [
        "Asset path: wp-content",
        "Asset path: wp-includes",
        "Asset path: wp-json",
        "Asset path: wp-block-library",
        "wp-login.php found",
        "WP REST API posts endpoint",
        "Plugin directory listing",
        "wp-includes/version.php accessible"
      ],
      "confidence_score": 100
    }
  },
  "languages": {
    "PHP": {
      "confidence": 3,
      "evidence": [
        "Inferred from WordPress detection"
      ],
      "confidence_score": 45
    }
  },
  "databases": {
    "MySQL/MariaDB": {
      "confidence": 3,
      "evidence": [
        "Inferred from WordPress detection"
      ],
      "confidence_score": 45
    }
  },
  "cloud": {
    "WordPress VIP": {
      "confidence": 1,
      "evidence": [
        "DNS CNAME: abercrombie.go-vip.net."
      ],
      "confidence_score": 15
    }
  },
  "waf": {},
  "security_headers": {
    "Strict-Transport-Security": {
      "present": false,
      "value": "",
      "description": "HSTS"
    },
    "Content-Security-Policy": {
      "present": false,
      "value": "",
      "description": "CSP"
    },
    "X-Frame-Options": {
      "present": false,
      "value": "",
      "description": "Clickjacking protection"
    },
    "X-Content-Type-Options": {
      "present": false,
      "value": "",
      "description": "MIME-sniffing protection"
    },
    "X-XSS-Protection": {
      "present": false,
      "value": "",
      "description": "XSS Filter"
    },
    "Referrer-Policy": {
      "present": false,
      "value": "",
      "description": "Referrer control"
    },
    "Permissions-Policy": {
      "present": false,
      "value": "",
      "description": "Feature policy"
    }
  },
  "interesting_findings": [],
  "endpoints": {
    "/robots.txt": {
      "status": 200,
      "size": 183,
      "content_type": "text/plain; charset=utf-8",
      "server": "nginx"
    },
    "/wp-login.php": {
      "status": 200,
      "size": 11733,
      "content_type": "text/html; charset=UTF-8",
      "server": "nginx"
    },
    "/wp-json/wp/v2/posts": {
      "status": 200,
      "size": 223462,
      "content_type": "application/json; charset=UTF-8",
      "server": "nginx"
    },
    "/wp-content/plugins/": {
      "status": 200,
      "size": 0,
      "content_type": "text/html; charset=utf-8",
      "server": "nginx"
    },
    "/wp-includes/version.php": {
      "status": 200,
      "size": 0,
      "content_type": "text/html; charset=utf-8",
      "server": "nginx"
    }
  },
  "dns": {
    "A": [
      "192.0.66.114"
    ],
    "AAAA": [
      "2a04:fa87:fffd::c000:4272"
    ],
    "CNAME": [
      "abercrombie.go-vip.net."
    ]
  },
  "ssl": {
    "version": "TLSv1.3",
    "cipher": "TLS_AES_256_GCM_SHA384",
    "subject": [
      [
        [
          "commonName",
          "corporate.abercrombie.com"
        ]
      ]
    ],
    "issuer": [
      [
        [
          "countryName",
          "US"
        ]
      ],
      [
        [
          "organizationName",
          "Let's Encrypt"
        ]
      ],
      [
        [
          "commonName",
          "YE2"
        ]
      ]
    ],
    "not_after": "Oct 20 16:46:39 2026 GMT",
    "not_before": "Jul 22 16:46:40 2026 GMT",
    "san": [
      [
        "DNS",
        "corporate.abercrombie.com"
      ]
    ]
  },
  "php_version": null,
  "detected_plugins_themes": [
    "Theme: anfco"
  ],
  "base": {
    "status_code": 200,
    "final_url": "https://corporate.abercrombie.com/",
    "response_time": 0.8097586631774902,
    "content_length": 147286,
    "content_type": "text/html; charset=UTF-8",
    "history": []
  },
  "favicon_hash": "c6acedaff906029fc5455d9ec52c7f42",
  "timing": {
    "samples": [
      0.20941638946533203,
      0.24700355529785156,
      0.16939949989318848
    ],
    "average": 0.20860648155212402
  },
  "backend_guess": {
    "primary_language": {
      "name": "PHP",
      "confidence": 45,
      "evidence": [
        "Inferred from WordPress detection"
      ]
    },
    "primary_framework": {
      "name": "WordPress",
      "confidence": 100,
      "evidence": [
        "Asset path: wp-content",
        "Asset path: wp-includes",
        "Asset path: wp-json",
        "Asset path: wp-block-library",
        "wp-login.php found",
        "WP REST API posts endpoint",
        "Plugin directory listing",
        "wp-includes/version.php accessible"
      ]
    },
    "web_server": {
      "name": "Nginx",
      "confidence": 15,
      "evidence": [
        "Server/Via header: nginx"
      ]
    },
    "database": {
      "name": "MySQL/MariaDB",
      "confidence": 45,
      "evidence": [
        "Inferred from WordPress detection"
      ]
    },
    "hosting": {
      "name": "WordPress VIP",
      "confidence": 15,
      "evidence": [
        "DNS CNAME: abercrombie.go-vip.net."
      ]
    }
  },
  "mock_backend_code": "// Estimated WordPress Backend Structure\n// ============================================================\n\n// wp-config.php (core configuration)\ndefine('DB_NAME', 'wordpress_db');\ndefine('DB_USER', 'wp_user');\ndefine('DB_PASSWORD', '********');\ndefine('DB_HOST', 'localhost');\ndefine('DB_CHARSET', 'utf8mb4');\ndefine('DB_COLLATE', 'utf8mb4_unicode_ci');\n\n// Authentication keys (should be unique)\ndefine('AUTH_KEY',         'unique-key-here');\ndefine('SECURE_AUTH_KEY',  'unique-key-here');\ndefine('LOGGED_IN_KEY',    'unique-key-here');\ndefine('NONCE_KEY',        'unique-key-here');\n\n// Table prefix\n$wpdb->prefix = 'wp_';\n\n// wp-content/themes/custom-theme/functions.php\nadd_action('wp_enqueue_scripts', function() {\n    wp_enqueue_style('main', get_stylesheet_uri());\n    wp_enqueue_script('app', get_template_directory_uri() . '/js/app.js');\n});\n\n// Custom post type registration\nadd_action('init', function() {\n    register_post_type('product', [\n        'labels' => ['name' => 'Products', 'singular_name' => 'Product'],\n        'public' => true,\n        'has_archive' => true,\n        'supports' => ['title', 'editor', 'thumbnail'],\n    ]);\n});\n\n// Estimated stack: PHP + WordPress + MySQL/MariaDB + Nginx\n// Hosting: Likely WordPress VIP (go-vip.net detected in DNS)\n"
