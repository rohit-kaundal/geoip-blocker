// Cloudflare Worker Script for India-Only Geo-blocking
// Allows traffic only from India, blocks specific states and districts

addEventListener("fetch", (event) => {
  event.respondWith(handleRequest(event.request));
});

async function handleRequest(request) {
  // Get geolocation data from Cloudflare
  const country = request.cf?.country || "UNKNOWN";
  const stateCode = request.cf?.regionCode || "UNKNOWN"; // Indian state code
  const city = request.cf?.city || "UNKNOWN";
  const timezone = request.cf?.timezone || "UNKNOWN";

  // Get client IP
  const clientIP = request.headers.get("CF-Connecting-IP") ||
    request.headers.get("X-Forwarded-For")?.split(",")[0] ||
    "UNKNOWN";

  // Configuration - Update these arrays as needed
  const config = {
    // States to block (ISO 3166-2:IN codes)
    blockedStates: [
      "AS", // Assam
      "OR", // Odisha
      "AP", // Andhra Pradesh
      "TG", // Telangana
      "NL", // Nagaland
      "SK", // Sikkim
      "RJ", // Rajasthan
      // Add more state codes as needed
    ],

    // Districts/Cities to block (case-insensitive)
    blockedDistricts: [
      // Maharashtra specific cities (even though state is allowed)
      "Kalyan",
      "Thane",
      "Mumbai",
      "Pune",
      "Nagpur",
      "Nashik",
      "Aurangabad",

      // Assam districts
      "Guwahati",
      "Dibrugarh",
      "Silchar",
      "Jorhat",
      "Tezpur",

      // Odisha districts
      "Bhubaneswar",
      "Cuttack",
      "Rourkela",
      "Berhampur",
      "Sambalpur",

      // Andhra Pradesh districts
      "Visakhapatnam",
      "Vijayawada",
      "Guntur",
      "Nellore",
      "Kurnool",
      "Rajahmundry",

      // Telangana districts
      "Hyderabad",
      "Secunderabad",
      "Warangal",
      "Nizamabad",
      "Karimnagar",

      // Nagaland districts
      "Kohima",
      "Dimapur",
      "Mokokchung",
      "Tuensang",

      // Sikkim districts
      "Gangtok",
      "Namchi",
      "Gyalshing",
      "Mangan",

      // Rajasthan districts
      "Jaipur",
      "Jodhpur",
      "Udaipur",
      "Kota",
      "Ajmer",
      "Bikaner",
      "Alwar",
      "Bharatpur",
      // Add more districts as needed
    ],

    // Whitelist specific IPs (optional)
    whitelistedIPs: [
      "192.168.1.100",
      "203.0.113.0/24", // CIDR notation
      // Add your trusted IPs here
    ],

    // Emergency bypass (set to true to allow all traffic)
    emergencyBypass: false,
  };

  // Emergency bypass check
  if (config.emergencyBypass) {
    console.log("Emergency bypass active - allowing all traffic");
    return await fetch(request);
  }

  // Check if IP is whitelisted
  if (isIPWhitelisted(clientIP, config.whitelistedIPs)) {
    console.log(`Whitelisted IP allowed: ${clientIP}`);
    return await fetch(request);
  }

  // STEP 1: Block all non-India traffic
  if (country !== "IN") {
    return createBlockedResponse(
      `Access denied. This website is only accessible from India.`,
      "COUNTRY_BLOCKED",
      {
        country,
        state: stateCode,
        city,
        ip: clientIP,
        reason: `Traffic from ${getCountryName(country)} is not allowed`,
      },
    );
  }

  // STEP 2: Block specific Indian states
  if (config.blockedStates.includes(stateCode)) {
    return createBlockedResponse(
      `Access denied from ${
        getStateName(stateCode)
      }. This state is currently blocked.`,
      "STATE_BLOCKED",
      {
        country,
        state: stateCode,
        city,
        ip: clientIP,
        reason: `Traffic from ${getStateName(stateCode)} state is blocked`,
      },
    );
  }

  // STEP 3: Block specific districts/cities
  if (isDistrictBlocked(city, config.blockedDistricts)) {
    return createBlockedResponse(
      `Access denied from ${city}. This district/city is currently blocked.`,
      "DISTRICT_BLOCKED",
      {
        country,
        state: stateCode,
        city,
        ip: clientIP,
        reason: `Traffic from ${city} district/city is blocked`,
      },
    );
  }

  // Log successful access
  console.log(
    `✅ Access granted: ${city}, ${
      getStateName(stateCode)
    }, India (IP: ${clientIP})`,
  );

  // Add custom headers to identify allowed traffic
  const response = await fetch(request);
  const newResponse = new Response(response.body, response);
  newResponse.headers.set("X-Geo-Allowed", "true");
  newResponse.headers.set(
    "X-Geo-Location",
    `${city}, ${getStateName(stateCode)}, India`,
  );

  return newResponse;
}

// Check if IP is in whitelist
function isIPWhitelisted(clientIP, whitelist) {
  return whitelist.some((ip) => {
    if (ip.includes("/")) {
      return isIPInCIDR(clientIP, ip);
    }
    return clientIP === ip;
  });
}

// Check if district/city is blocked (case-insensitive partial match)
function isDistrictBlocked(city, blockedDistricts) {
  if (!city || city === "UNKNOWN") return false;

  const cityLower = city.toLowerCase();
  return blockedDistricts.some((district) =>
    cityLower.includes(district.toLowerCase()) ||
    district.toLowerCase().includes(cityLower)
  );
}

// CIDR check for IP ranges
function isIPInCIDR(ip, cidr) {
  const [network, prefixLength] = cidr.split("/");
  if (!prefixLength) return ip === network;

  const ipInt = ipToInt(ip);
  const networkInt = ipToInt(network);
  const mask = (0xFFFFFFFF << (32 - parseInt(prefixLength))) >>> 0;

  return (ipInt & mask) === (networkInt & mask);
}

function ipToInt(ip) {
  return ip.split(".").reduce(
    (acc, octet) => (acc << 8) + parseInt(octet),
    0,
  ) >>> 0;
}

// Create comprehensive blocked response
function createBlockedResponse(message, blockType, details) {
  const html = `
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Access Restricted</title>
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body { 
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            min-height: 100vh;
            display: flex;
            align-items: center;
            justify-content: center;
            color: #333;
        }
        .container {
            background: white;
            border-radius: 15px;
            box-shadow: 0 20px 40px rgba(0,0,0,0.1);
            padding: 40px;
            max-width: 600px;
            width: 90%;
            text-align: center;
        }
        .error-icon {
            font-size: 64px;
            margin-bottom: 20px;
        }
        .error-code {
            font-size: 48px;
            font-weight: bold;
            color: #e74c3c;
            margin-bottom: 10px;
        }
        .error-title {
            font-size: 24px;
            font-weight: 600;
            color: #2c3e50;
            margin-bottom: 20px;
        }
        .error-message {
            font-size: 16px;
            color: #555;
            line-height: 1.6;
            margin-bottom: 30px;
        }
        .details-box {
            background: #f8f9fa;
            border-radius: 8px;
            padding: 20px;
            margin: 20px 0;
            text-align: left;
        }
        .details-title {
            font-weight: 600;
            color: #2c3e50;
            margin-bottom: 15px;
            text-align: center;
        }
        .detail-row {
            display: flex;
            justify-content: space-between;
            margin-bottom: 8px;
            padding: 5px 0;
            border-bottom: 1px solid #e9ecef;
        }
        .detail-label {
            font-weight: 500;
            color: #666;
        }
        .detail-value {
            color: #333;
            font-family: monospace;
        }
        .block-type {
            display: inline-block;
            padding: 4px 12px;
            border-radius: 20px;
            font-size: 12px;
            font-weight: 600;
            text-transform: uppercase;
            margin-bottom: 20px;
        }
        .country-blocked { background: #fee; color: #c53030; }
        .state-blocked { background: #fef5e7; color: #d69e2e; }
        .district-blocked { background: #edf2f7; color: #4a5568; }
        
        .footer {
            margin-top: 30px;
            padding-top: 20px;
            border-top: 1px solid #e9ecef;
            font-size: 12px;
            color: #999;
        }
        
        @media (max-width: 600px) {
            .container { padding: 30px 20px; }
            .error-code { font-size: 36px; }
            .error-title { font-size: 20px; }
        }
    </style>
</head>
<body>
    <div class="container">
        <div class="error-icon">🚫</div>
        <div class="error-code">403</div>
        <div class="error-title">Access Restricted</div>
        <div class="block-type ${blockType.toLowerCase().replace("_", "-")}">${
    blockType.replace("_", " ")
  }</div>
        <div class="error-message">${message}</div>
        
        <div class="details-box">
            <div class="details-title">📍 Request Information</div>
            <div class="detail-row">
                <span class="detail-label">Country:</span>
                <span class="detail-value">${
    getCountryName(details.country)
  } (${details.country})</span>
            </div>
            <div class="detail-row">
                <span class="detail-label">State/Region:</span>
                <span class="detail-value">${
    getStateName(details.state)
  } (${details.state})</span>
            </div>
            <div class="detail-row">
                <span class="detail-label">City/District:</span>
                <span class="detail-value">${details.city}</span>
            </div>
            <div class="detail-row">
                <span class="detail-label">IP Address:</span>
                <span class="detail-value">${details.ip}</span>
            </div>
            <div class="detail-row">
                <span class="detail-label">Block Reason:</span>
                <span class="detail-value">${details.reason}</span>
            </div>
            <div class="detail-row">
                <span class="detail-label">Timestamp:</span>
                <span class="detail-value">${new Date().toISOString()}</span>
            </div>
        </div>
        
        <div class="footer">
            <p>If you believe this is an error, please contact the website administrator.</p>
            <p>Reference ID: ${generateReferenceId()}</p>
        </div>
    </div>
</body>
</html>`;

  // Log the blocking event
  console.log(
    `🚫 ${blockType}: ${details.reason} | ${details.ip} | ${details.city}, ${details.state}, ${details.country}`,
  );

  return new Response(html, {
    status: 403,
    headers: {
      "Content-Type": "text/html; charset=utf-8",
      "X-Block-Type": blockType,
      "X-Block-Reason": details.reason,
      "X-Geo-Country": details.country,
      "X-Geo-State": details.state,
      "X-Geo-City": details.city,
      "X-Client-IP": details.ip,
      "Cache-Control": "no-cache, no-store, must-revalidate",
    },
  });
}

// Generate unique reference ID for blocked requests
function generateReferenceId() {
  return Date.now().toString(36) + Math.random().toString(36).substr(2, 5);
}

// Get country name from country code
function getCountryName(code) {
  const countries = {
    "IN": "India",
    "US": "United States",
    "GB": "United Kingdom",
    "CA": "Canada",
    "AU": "Australia",
    "DE": "Germany",
    "FR": "France",
    "JP": "Japan",
    "CN": "China",
    // Add more as needed
  };
  return countries[code] || code;
}

// Convert Indian state codes to readable names
function getStateName(code) {
  const stateNames = {
    "AN": "Andaman and Nicobar Islands",
    "AP": "Andhra Pradesh",
    "AR": "Arunachal Pradesh",
    "AS": "Assam",
    "BR": "Bihar",
    "CH": "Chandigarh",
    "CT": "Chhattisgarh",
    "DN": "Dadra and Nagar Haveli and Daman and Diu",
    "DL": "Delhi",
    "GA": "Goa",
    "GJ": "Gujarat",
    "HR": "Haryana",
    "HP": "Himachal Pradesh",
    "JK": "Jammu and Kashmir",
    "JH": "Jharkhand",
    "KA": "Karnataka",
    "KL": "Kerala",
    "LA": "Ladakh",
    "LD": "Lakshadweep",
    "MP": "Madhya Pradesh",
    "MH": "Maharashtra",
    "MN": "Manipur",
    "ML": "Meghalaya",
    "MZ": "Mizoram",
    "NL": "Nagaland",
    "OR": "Odisha",
    "PY": "Puducherry",
    "PB": "Punjab",
    "RJ": "Rajasthan",
    "SK": "Sikkim",
    "TN": "Tamil Nadu",
    "TG": "Telangana",
    "TR": "Tripura",
    "UP": "Uttar Pradesh",
    "UT": "Uttarakhand",
    "WB": "West Bengal",
  };

  return stateNames[code] || code;
}
