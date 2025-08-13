document.addEventListener('DOMContentLoaded', () => {
    const emailContentTextArea = document.getElementById('emailContent');
    const userKeywordsTextArea = document.getElementById('userKeywords');
    const detectButton = document.getElementById('detectButton');
    const indicatorList = document.getElementById('indicatorList');
    const noIndicatorsMessage = document.getElementById('noIndicatorsMessage');
    const scoreValueSpan = document.getElementById('scoreValue');
    const scoreBar = document.getElementById('scoreBar');
    const scoreMessageP = document.getElementById('scoreMessage');

    detectButton.addEventListener('click', analyzeEmail);

    function analyzeEmail() {
        const emailContent = emailContentTextArea.value.toLowerCase();
        indicatorList.innerHTML = ''; // Clear previous results
        noIndicatorsMessage.classList.add('hidden'); // Hide "no indicators" message
        let phishingScore = 0; // Initialize score

        const indicators = [];

        // --- Phishing Indicator Checks ---

        // 1. Urgency and Threatening Language
        const urgencyKeywords = [
            'immediate action required', 'account suspended', 'urgent', 'act now',
            'security alert', 'compromised', 'locked', 'verify your account',
            'failure to comply', 'your account will be closed', 'fraud alert',
            'unauthorized access', 'important security message', 'deactivated'
        ];
        urgencyKeywords.forEach(keyword => {
            if (emailContent.includes(keyword)) {
                indicators.push(`<strong>Urgency/Threat:</strong> "${keyword}" detected. Phishing emails often create a strong sense of urgency or threat.`);
                phishingScore += 10;
            }
        });

        // 2. Generic Salutations
        const genericSalutations = [
            'dear customer', 'dear user', 'valued member', 'attention', 'dear sir/madam'
        ];
        genericSalutations.forEach(salutation => {
            // Check for the exact phrase and avoid false positives if a legitimate name contains "customer"
            const regex = new RegExp(`\\b${salutation}\\b`, 'i');
            if (regex.test(emailContent) && !/\b(hi|hello|greetings)\s+\w+/i.test(emailContent)) {
                 indicators.push(`<strong>Generic Salutation:</strong> "${salutation}" detected. Legitimate organizations usually address you by name.`);
                phishingScore += 8;
            }
        });

        // 3. Spelling and Grammatical Errors (More sophisticated but still basic check)
        const commonErrors = [
            'recieve', 'seperate', 'beleive', 'defenitely', 'enviroment',
            'acommodate', 'guaranttee', 'independant', 'priviledge',
            'succesfull', 'adress', 'offical', 'unfortunetly', 'calender'
        ];
        let errorCount = 0;
        commonErrors.forEach(error => {
            const regex = new RegExp(`\\b${error}\\b`, 'i'); // Word boundary for better matching
            if (regex.test(emailContent)) {
                indicators.push(`<strong>Spelling/Grammar Error:</strong> Potentially misspelled word "${error}" detected. Phishing emails often contain errors.`);
                errorCount++;
            }
        });
        if (errorCount > 0) {
            phishingScore += Math.min(errorCount * 5, 20); // Max 20 points for multiple errors
        }


        // 4. Suspicious Links (More sophisticated regex to extract URLs)
        // Regex to find common URL patterns. This is still not foolproof but better than before.
        // It captures http/https, optional www, domain, TLD, and optional path/query.
        const urlRegex = /(https?:\/\/(?:www\.|(?!www))[a-zA-Z0-9][a-zA-Z0-9-]+[a-zA-Z0-9]\.[^\s]{2,}|www\.[a-zA-Z0-9][a-zA-Z0-9-]+[a-zA-Z0-9]\.[^\s]{2,}|https?:\/\/[a-zA-Z0-9]+\.[^\s]{2,}|[a-zA-Z0-9]+\.[^\s]{2,})/gi;
        const extractedUrls = emailContent.match(urlRegex);

        const trustedDomains = ['google.com', 'microsoft.com', 'apple.com', 'amazon.com', 'facebook.com',
                                'linkedin.com', 'twitter.com', 'instagram.com', 'youtube.com',
                                'paypal.com', 'bankofamerica.com', 'chase.com', 'wells.com', // Example banks
                                'netflix.com', 'spotify.com', 'ebay.com', 'flipkart.com', 'amazon.in']; // Add more as needed

        if (extractedUrls) {
            extractedUrls.forEach(url => {
                let isTrusted = false;
                let hostname = '';
                try {
                    const urlObj = new URL(url);
                    hostname = urlObj.hostname;

                    for (const trusted of trustedDomains) {
                        // Check if the hostname *ends with* a trusted domain (e.g., mail.google.com -> google.com)
                        if (hostname.endsWith(trusted)) {
                            isTrusted = true;
                            break;
                        }
                    }

                    if (!isTrusted) {
                        indicators.push(`<strong>Suspicious Link/Domain:</strong> Found link to potentially untrusted domain: <a href="${url}" target="_blank" rel="noopener noreferrer">${hostname}</a>. Always hover over links to verify.`);
                        phishingScore += 15; // Higher score for suspicious domains
                    } else {
                        // Even if trusted, look for misleading text in the link
                        if (!emailContent.includes(hostname.split('.')[0])) { // If the domain's root name isn't clearly visible in the surrounding text
                            indicators.push(`<strong>Misleading Link Text:</strong> Link to trusted domain (${hostname}) found, but context might be misleading. Always double-check.`);
                            phishingScore += 5; // A small penalty for potential deception
                        }
                    }

                    // Look for common misleading link texts like "click here" etc.
                    const linkTextPatterns = [
                        'click here', 'verify your account', 'update your details',
                        'login now', 'download report', 'view invoice', 'confirm your identity'
                    ];
                    linkTextPatterns.forEach(pattern => {
                        if (emailContent.includes(pattern)) { // This is a simple check, could be improved to check text *around* the link
                            indicators.push(`<strong>Generic Call-to-Action:</strong> Phrase "${pattern}" near a link detected. Be cautious with generic calls to action.`);
                            phishingScore += 5;
                        }
                    });

                } catch (e) {
                    // console.error("Invalid URL detected:", url, e);
                    indicators.push(`<strong>Invalid/Malformed URL:</strong> Detected a string that looks like a URL but is malformed: "${url}". This can be a sign of deception.`);
                    phishingScore += 10;
                }
            });
        }


        // 5. Requests for Personal Information (Directly asking for sensitive data)
        const infoRequestKeywords = [
            'credit card number', 'bank details', 'social security number', 'password',
            'pin number', 'date of birth', 'mothers maiden name', 'security questions',
            'one-time password', 'otp'
        ];
        infoRequestKeywords.forEach(keyword => {
            if (emailContent.includes(keyword)) {
                indicators.push(`<strong>Information Request:</strong> Request for sensitive information like "${keyword}" detected. Legitimate companies rarely ask for this via email.`);
                phishingScore += 20; // High score for direct info requests
            }
        });

        // 6. Unexpected Attachments (Cannot scan content, only mentions)
        const attachmentKeywords = [
            'see attached', 'invoice attached', 'receipt attached', 'document attached',
            'report attached', 'statement attached', 'click to view'
        ];
        attachmentKeywords.forEach(keyword => {
            if (emailContent.includes(keyword)) {
                indicators.push(`<strong>Unexpected Attachment Mention:</strong> Phrase "${keyword}" detected. Be cautious with unexpected attachments, especially from unknown senders.`);
                phishingScore += 10;
            }
        });

        // 7. Abnormal Sender (Cannot check actual sender, but look for odd display names)
        // This is extremely rudimentary and relies on the user copy-pasting sender info.
        // In a real scenario, you'd check email headers.
        const senderPatterns = [
            /noreply@/g, /support@/g, /security@/g, /admin@/g, /info@/g
        ];
        senderPatterns.forEach(pattern => {
            if (emailContent.startsWith(pattern.source.replace(/\\b/g, '').replace('g', '')) && !emailContent.includes(pattern.source.split('@')[0] + '.')) {
                 indicators.push(`<strong>Generic Sender:</strong> Email appears to be from a generic address like "${pattern.source.split('@')[0]}@".`);
                phishingScore += 5;
            }
        });


        // 8. User-Defined Rules
        const userDefinedKeywords = userKeywordsTextArea.value.split('\n')
                                    .map(kw => kw.trim().toLowerCase())
                                    .filter(kw => kw.length > 0);

        userDefinedKeywords.forEach(keyword => {
            if (emailContent.includes(keyword)) {
                indicators.push(`<strong>User-Defined Alert:</strong> Your custom keyword "${keyword}" was found.`);
                phishingScore += 7; // Medium impact for user-defined
            }
        });


        // --- Display Results ---
        if (indicators.length > 0) {
            indicators.forEach(indicator => {
                const li = document.createElement('li');
                li.innerHTML = indicator;
                indicatorList.appendChild(li);
            });
        } else {
            noIndicatorsMessage.classList.remove('hidden');
        }

        // --- Update Phishing Score ---
        // Cap the score at 100 for display
        phishingScore = Math.min(phishingScore, 100);

        scoreValueSpan.textContent = `${phishingScore}%`;
        scoreBar.style.width = `${phishingScore}%`;

        if (phishingScore === 0) {
            scoreMessageP.textContent = "Very Low Risk (based on simple client-side analysis).";
            scoreBar.style.backgroundColor = '#28a745'; // Green
            scoreBar.style.backgroundImage = 'none';
        } else if (phishingScore < 30) {
            scoreMessageP.textContent = "Low to Moderate Risk. Exercise caution.";
            scoreBar.style.background = 'linear-gradient(to right, #28a745, #ffc107)';
        } else if (phishingScore < 60) {
            scoreMessageP.textContent = "Moderate to High Risk. Proceed with extreme caution.";
            scoreBar.style.background = 'linear-gradient(to right, #ffc107, #dc3545)';
        } else {
            scoreMessageP.textContent = "High Risk! This email shows strong signs of being a phishing attempt. Do NOT click links or provide information.";
            scoreBar.style.backgroundColor = '#dc3545'; // Red
            scoreBar.style.backgroundImage = 'none';
        }
    }
});