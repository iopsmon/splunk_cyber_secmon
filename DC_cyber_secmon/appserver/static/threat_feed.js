require([
    'jquery',
    'splunkjs/mvc',
    'splunkjs/mvc/simplexml/ready!'
], function($, mvc) {
    
    // Load Splunk Security Research Feed
    function loadSplunkResearch() {
        var feedUrl = "https://research.splunk.com/feed.xml";
        var proxyUrl = "https://api.allorigins.win/raw?url=" + encodeURIComponent(feedUrl);
        
        $.ajax({
            url: proxyUrl,
            dataType: 'text',
            timeout: 10000,
            success: function(data) {
                try {
                    var parser = new DOMParser();
                    var xml = parser.parseFromString(data, "text/xml");
                    var items = xml.querySelectorAll("item");
                    
                    if (items.length === 0) {
                        throw new Error("No items found in feed");
                    }
                    
                    var html = '<ul style="list-style: none; padding: 0;">';
                    
                    for(var i = 0; i < Math.min(items.length, 10); i++) {
                        var title = items[i].querySelector("title") ? items[i].querySelector("title").textContent : "No title";
                        var link = items[i].querySelector("link") ? items[i].querySelector("link").textContent : "#";
                        var pubDate = items[i].querySelector("pubDate") ? items[i].querySelector("pubDate").textContent : "";
                        var description = items[i].querySelector("description") ? items[i].querySelector("description").textContent : "";
                        
                        var formattedDate = "";
                        if (pubDate) {
                            var date = new Date(pubDate);
                            formattedDate = date.toLocaleDateString('en-GB');
                        }
                        
                        html += '<li style="margin-bottom: 15px; padding: 10px; background-color: #1a1a1a; border-left: 3px solid #00a8e1;">';
                        html += '<div><a href="' + link + '" target="_blank" style="color: #00a8e1; font-weight: bold; text-decoration: none;">' + title + '</a></div>';
                        if (formattedDate) {
                            html += '<div style="color: #999; font-size: 0.9em; margin-top: 5px;">' + formattedDate + '</div>';
                        }
                        if (description) {
                            var truncDesc = description.length > 150 ? description.substring(0, 150) + '...' : description;
                            html += '<div style="color: #ccc; font-size: 0.9em; margin-top: 5px;">' + truncDesc + '</div>';
                        }
                        html += '</li>';
                    }
                    
                    html += '</ul>';
                    $('#splunk_research_feed').html(html);
                } catch(e) {
                    console.error("Error parsing Splunk Research feed:", e);
                    showSplunkResearchError();
                }
            },
            error: function(xhr, status, error) {
                console.error("Failed to load Splunk Research feed:", status, error);
                showSplunkResearchError();
            }
        });
    }
    
    function showSplunkResearchError() {
        $('#splunk_research_feed').html(
            '<p style="color: #ff6b6b;">Unable to load feed. This may be due to network restrictions or CORS policies.</p>' +
            '<p style="color: #ccc;">Visit directly: <a href="https://research.splunk.com/detections/" target="_blank" style="color: #00a8e1;">Splunk Security Research</a></p>'
        );
    }
    
    // Load CISA KEV Catalog
    function loadCISAKEV() {
        var kevUrl = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
        
        $.ajax({
            url: kevUrl,
            dataType: 'json',
            timeout: 10000,
            success: function(data) {
                try {
                    var vulnerabilities = data.vulnerabilities || [];
                    
                    if (vulnerabilities.length === 0) {
                        throw new Error("No vulnerabilities found");
                    }
                    
                    // Sort by date added (most recent first)
                    vulnerabilities.sort(function(a, b) {
                        return new Date(b.dateAdded) - new Date(a.dateAdded);
                    });
                    
                    var html = '<table style="width: 100%; border-collapse: collapse; color: #ccc;">';
                    html += '<thead><tr style="background-color: #2a2a2a; border-bottom: 2px solid #00a8e1;">';
                    html += '<th style="padding: 10px; text-align: left;">CVE ID</th>';
                    html += '<th style="padding: 10px; text-align: left;">Vendor/Product</th>';
                    html += '<th style="padding: 10px; text-align: left;">Vulnerability</th>';
                    html += '<th style="padding: 10px; text-align: left;">Date Added</th>';
                    html += '</tr></thead><tbody>';
                    
                    for(var i = 0; i < Math.min(vulnerabilities.length, 15); i++) {
                        var vuln = vulnerabilities[i];
                        var truncVuln = vuln.vulnerabilityName.length > 60 ? 
                            vuln.vulnerabilityName.substring(0, 60) + '...' : 
                            vuln.vulnerabilityName;
                        
                        html += '<tr style="border-bottom: 1px solid #444;">';
                        html += '<td style="padding: 10px;"><a href="https://nvd.nist.gov/vuln/detail/' + vuln.cveID + '" target="_blank" style="color: #00a8e1; text-decoration: none;">' + vuln.cveID + '</a></td>';
                        html += '<td style="padding: 10px;">' + vuln.vendorProject + '</td>';
                        html += '<td style="padding: 10px; font-size: 0.9em;">' + truncVuln + '</td>';
                        html += '<td style="padding: 10px;">' + vuln.dateAdded + '</td>';
                        html += '</tr>';
                    }
                    
                    html += '</tbody></table>';
                    html += '<div style="margin-top: 10px; text-align: right;"><a href="https://www.cisa.gov/known-exploited-vulnerabilities-catalog" target="_blank" style="color: #00a8e1;">View Full KEV Catalog →</a></div>';
                    
                    $('#cisa_kev_feed').html(html);
                } catch(e) {
                    console.error("Error parsing CISA KEV data:", e);
                    showCISAKEVError();
                }
            },
            error: function(xhr, status, error) {
                console.error("Failed to load CISA KEV catalog:", status, error);
                showCISAKEVError();
            }
        });
    }
    
    function showCISAKEVError() {
        $('#cisa_kev_feed').html(
            '<p style="color: #ff6b6b;">Unable to load KEV catalog. This may be due to network restrictions or CORS policies.</p>' +
            '<p style="color: #ccc;">Visit directly: <a href="https://www.cisa.gov/known-exploited-vulnerabilities-catalog" target="_blank" style="color: #00a8e1;">CISA KEV Catalog</a></p>'
        );
    }
    
    // Initialize feeds when dashboard loads
    loadSplunkResearch();
    loadCISAKEV();
    
    // Optional: Refresh feeds every 30 minutes
    setInterval(function() {
        loadSplunkResearch();
        loadCISAKEV();
    }, 1800000); // 30 minutes in milliseconds
    
});
