import argparse
import sys
from phishing_analyzer import URLAnalyzer

def main():
    parser = argparse.ArgumentParser(description='Advanced Phishing URL Detector - Command Line Interface')
    parser.add_argument('url', help='URL to analyze for phishing risk')
    parser.add_argument('-v', '--verbose', action='store_true', help='Show detailed analysis')
    parser.add_argument('-j', '--json', action='store_true', help='Output results in JSON format')
    parser.add_argument('-s', '--safe-url', action='store_true', help='Only show safe URL suggestion if available')
    
    args = parser.parse_args()
    
    try:
        # Initialize analyzer
        analyzer = URLAnalyzer()
        
        # Analyze URL
        print(f"Analyzing URL: {args.url}")
        print("-" * 50)
        
        results = analyzer.analyze_url(args.url)
        
        if args.json:
            import json
            print(json.dumps(results, indent=2, default=str))
            return
        
        if args.safe_url:
            if results['safe_url']:
                print(f"Safe alternative: {results['safe_url']}")
            else:
                print("No safe alternative found.")
            return
        
        # Display results
        print(f"Risk Score: {results['risk_score']}/100")
        print(f"Risk Level: {results['risk_level']}")
        print(f"Recommendation: {results['recommendation']}")
        
        if results['safe_url']:
            print(f"Safe Alternative: {results['safe_url']}")
        
        if args.verbose:
            print("\nDetailed Analysis:")
            print("-" * 30)
            
            features = results['features']
            print(f"Domain: {features.get('domain', 'N/A')}")
            print(f"TLD: {features.get('tld', 'N/A')}")
            print(f"HTTPS: {'Yes' if features.get('has_https', 0) else 'No'}")
            print(f"Domain Age: {features.get('domain_age', 'Unknown')} days")
            print(f"Typosquatting: {'Yes' if features.get('is_typosquatting', 0) else 'No'}")
            print(f"Known Phishing: {'Yes' if features.get('known_phishing', False) else 'No'}")
            
            if features.get('detected_brands'):
                print(f"Detected Brands: {', '.join(features['detected_brands'])}")
        
        print(f"\nReasons for assessment:")
        for i, reason in enumerate(results['reasons'], 1):
            print(f"{i}. {reason}")
            
    except Exception as e:
        print(f"Error analyzing URL: {e}", file=sys.stderr)
        sys.exit(1)

if __name__ == "__main__":
    main()
