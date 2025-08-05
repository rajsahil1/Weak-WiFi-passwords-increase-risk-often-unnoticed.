// Wi-Fi Password Security Checker JavaScript

class PasswordSecurityChecker {
    constructor() {
        this.commonWeakPasswords = [
            "admin", "password", "123456", "123456789", "12345678", "qwerty", "abc123", 
            "password1", "admin123", "welcome", "1234567890", "111111", "000000", 
            "qwerty123", "iloveyou", "dragon", "monkey", "letmein", "wifi", "wifi123",
            "network", "network1", "router", "internet", "broadband", "default", "guest",
            "linksys", "netgear", "dlink", "tplink", "belkin", "asus", "root", "user"
        ];

        this.keyboardPatterns = [
            "qwerty", "asdf", "zxcv", "1234", "4567", "7890", "qwer", "wert", "erty",
            "sdfg", "dfgh", "xcvb", "cvbn"
        ];

        this.initializeElements();
        this.bindEvents();
    }

    initializeElements() {
        this.passwordInput = document.getElementById('password-input');
        this.passwordToggle = document.getElementById('password-toggle');
        this.strengthBar = document.getElementById('strength-bar');
        this.strengthLevel = document.getElementById('strength-level');
        this.strengthScore = document.querySelector('.strength-score');
        this.feedbackPositive = document.getElementById('feedback-positive');
        this.feedbackIssues = document.getElementById('feedback-issues');
        this.feedbackSuggestions = document.getElementById('feedback-suggestions');
    }

    bindEvents() {
        this.passwordInput.addEventListener('input', (e) => {
            this.analyzePassword(e.target.value);
        });

        this.passwordToggle.addEventListener('click', () => {
            this.togglePasswordVisibility();
        });
    }

    togglePasswordVisibility() {
        const isPassword = this.passwordInput.type === 'password';
        this.passwordInput.type = isPassword ? 'text' : 'password';
        
        const eyeOpen = this.passwordToggle.querySelectorAll('.eye-open');
        const eyeClosed = this.passwordToggle.querySelectorAll('.eye-closed');
        
        eyeOpen.forEach(el => el.classList.toggle('hidden', !isPassword));
        eyeClosed.forEach(el => el.classList.toggle('hidden', isPassword));
    }

    analyzePassword(password) {
        if (!password) {
            this.resetDisplay();
            return;
        }

        const analysis = this.performSecurityAnalysis(password);
        this.updateDisplay(analysis);
    }

    performSecurityAnalysis(password) {
        let score = 0;
        const issues = [];
        const suggestions = [];

        // Length scoring
        if (password.length < 6) {
            issues.push("Password is too short (minimum 8 characters recommended)");
            suggestions.push("Use at least 8 characters, preferably 12 or more");
            score += 0;
        } else if (password.length >= 6 && password.length < 8) {
            issues.push("Password could be longer for better security");
            suggestions.push("Use at least 8 characters for better protection");
            score += 1;
        } else if (password.length >= 8 && password.length < 12) {
            score += 2;
            suggestions.push("Consider using 12+ characters for excellent security");
        } else if (password.length >= 12) {
            score += 3;
        }

        // Character type diversity
        const hasLower = /[a-z]/.test(password);
        const hasUpper = /[A-Z]/.test(password);
        const hasNumbers = /\d/.test(password);
        const hasSymbols = /[!@#$%^&*()_+\-=\[\]{};':"\\|,.<>\/?~`]/.test(password);

        let charTypeCount = 0;
        if (hasLower) charTypeCount++;
        if (hasUpper) charTypeCount++;
        if (hasNumbers) charTypeCount++;
        if (hasSymbols) charTypeCount++;

        if (charTypeCount === 1) {
            issues.push("Uses only one type of character");
            suggestions.push("Mix uppercase, lowercase, numbers, and symbols");
            score += 0;
        } else if (charTypeCount === 2) {
            score += 1;
            suggestions.push("Add more character types for better security");
        } else if (charTypeCount === 3) {
            score += 2;
        } else if (charTypeCount === 4) {
            score += 3;
        }

        // Common password check
        const lowerPassword = password.toLowerCase();
        const isCommonPassword = this.commonWeakPasswords.some(weak => 
            lowerPassword === weak || lowerPassword.includes(weak)
        );
        
        if (isCommonPassword) {
            issues.push("Contains common weak password patterns");
            suggestions.push("Avoid common passwords that appear in breach databases");
            score = Math.max(0, score - 2);
        }

        // Keyboard pattern check
        const hasKeyboardPattern = this.keyboardPatterns.some(pattern => 
            lowerPassword.includes(pattern)
        );
        
        if (hasKeyboardPattern) {
            issues.push("Contains keyboard patterns (like 'qwerty' or '1234')");
            suggestions.push("Avoid sequential keyboard patterns");
            score = Math.max(0, score - 1);
        }

        // Repetition check
        const hasRepeatedChars = /(.)\1{2,}/.test(password);
        if (hasRepeatedChars) {
            issues.push("Contains repeated characters");
            suggestions.push("Avoid repeating the same character multiple times");
            score = Math.max(0, score - 1);
        }

        // Bonus points for longer passwords with good diversity
        if (password.length >= 10 && charTypeCount >= 3) {
            score += 1;
        }
        if (password.length >= 14 && charTypeCount === 4) {
            score += 1;
        }

        // Cap the score at 10
        score = Math.min(10, Math.max(0, score));

        return {
            score: score,
            issues: issues,
            suggestions: suggestions,
            isStrong: score >= 7 && issues.length <= 1
        };
    }

    updateDisplay(analysis) {
        // Update score display
        this.strengthScore.textContent = `${analysis.score}/10`;
        
        // Update strength bar width
        const percentage = (analysis.score / 10) * 100;
        this.strengthBar.style.width = `${percentage}%`;

        // Determine strength level and colors
        let levelText, levelClass, barClass;
        
        if (analysis.score <= 2) {
            levelText = "Very Weak - Easily cracked in seconds";
            levelClass = "very-weak";
            barClass = "strength-very-weak";
        } else if (analysis.score <= 4) {
            levelText = "Weak - Vulnerable to basic attacks";
            levelClass = "weak";
            barClass = "strength-weak";
        } else if (analysis.score <= 6) {
            levelText = "Moderate - Some protection but improvable";
            levelClass = "moderate";
            barClass = "strength-moderate";
        } else if (analysis.score <= 8) {
            levelText = "Good - Good security level";
            levelClass = "good";
            barClass = "strength-good";
        } else {
            levelText = "Strong - Excellent security";
            levelClass = "strong";
            barClass = "strength-strong";
        }

        // Update strength level display
        this.strengthLevel.textContent = levelText;
        this.strengthLevel.className = `strength-level ${levelClass}`;
        
        // Update strength bar color
        this.strengthBar.className = `strength-bar ${barClass}`;

        // Show/hide positive feedback
        if (analysis.isStrong) {
            this.feedbackPositive.classList.remove('hidden');
        } else {
            this.feedbackPositive.classList.add('hidden');
        }

        // Update issues display
        this.updateFeedbackIssues(analysis.issues);

        // Update suggestions display
        this.updateFeedbackSuggestions(analysis.suggestions, analysis.score);
    }

    updateFeedbackIssues(issues) {
        this.feedbackIssues.innerHTML = '';
        
        issues.forEach(issue => {
            const issueElement = document.createElement('div');
            issueElement.className = 'feedback-issue';
            issueElement.innerHTML = `
                <svg class="feedback-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                    <circle cx="12" cy="12" r="10"/>
                    <line x1="15" y1="9" x2="9" y2="15"/>
                    <line x1="9" y1="9" x2="15" y2="15"/>
                </svg>
                <span>${issue}</span>
            `;
            this.feedbackIssues.appendChild(issueElement);
        });
    }

    updateFeedbackSuggestions(suggestions, score) {
        const allSuggestions = [...suggestions];
        
        // Add general security tips for lower scores
        if (score < 7) {
            if (!allSuggestions.some(s => s.includes("12"))) {
                allSuggestions.push("Use at least 12 characters for Wi-Fi passwords");
            }
            if (!allSuggestions.some(s => s.includes("Mix"))) {
                allSuggestions.push("Mix uppercase, lowercase, numbers, and symbols");
            }
            allSuggestions.push("Avoid personal information like names or dates");
        }

        if (allSuggestions.length > 0) {
            this.feedbackSuggestions.innerHTML = `
                <h4>💡 Suggestions for Improvement</h4>
                <ul>
                    ${allSuggestions.slice(0, 5).map(suggestion => `<li>${suggestion}</li>`).join('')}
                </ul>
            `;
        } else {
            this.feedbackSuggestions.innerHTML = `
                <h4>✅ Excellent Password Security</h4>
                <p>Your password meets all security requirements for a strong Wi-Fi password.</p>
            `;
        }
    }

    resetDisplay() {
        this.strengthBar.style.width = '0%';
        this.strengthScore.textContent = '0/10';
        this.strengthLevel.textContent = 'Enter a password to begin';
        this.strengthLevel.className = 'strength-level';
        this.strengthBar.className = 'strength-bar';
        this.feedbackPositive.classList.add('hidden');
        this.feedbackIssues.innerHTML = '';
        this.feedbackSuggestions.innerHTML = '';
    }
}

// Initialize the password checker when the DOM is loaded
document.addEventListener('DOMContentLoaded', () => {
    new PasswordSecurityChecker();
});