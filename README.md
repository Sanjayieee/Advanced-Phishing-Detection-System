# Advanced Phishing Detection System

A sophisticated phishing URL detection system using fusion models with XGBoost and multiple ensemble methods. This system provides both server-client architecture and web interface for comprehensive phishing protection.

## 🚀 Features

### Advanced AI Models
- **Fusion Model**: Combines XGBoost, Random Forest, Gradient Boosting, Logistic Regression, and SVM
- **Ensemble Methods**: Voting, Stacking, and Weighted Ensemble approaches
- **Feature Engineering**: 50+ comprehensive URL features including:
  - URL structure analysis
  - Domain age and SSL certificate validation
  - Typosquatting detection
  - Brand impersonation analysis
  - Entropy and statistical features

### Server-Client Architecture
- **High-performance server** with multi-threading support
- **Client application** with interactive mode
- **JSON-based communication** protocol
- **Health monitoring** and statistics
- **Batch processing** capabilities

### Web Interface
- **Streamlit-based** modern UI
- **Real-time analysis** with detailed results
- **Educational content** about phishing protection
- **Visual risk assessment** with color coding

## 📋 Requirements

- Python 3.8+
- See `requirements.txt` for all dependencies

## 🛠️ Installation

1. **Clone or download the project**
```bash
git clone <repository-url>
cd Phishing_python_project
```

2. **Install dependencies**
```bash
pip install -r requirements.txt
```

3. **Ensure you have the dataset**
- Make sure `phishing_dataset.csv` is in the project directory
- The dataset should have columns: `URL` (or `url`) and `Label` (or `label`)

## 🎯 Quick Start

### 1. Train the Advanced Model
```bash
python train_advanced_model.py
```

### 2. Start the Server
```bash
python phishing_server.py --host 0.0.0.0 --port 5000
```

### 3. Use the Client
```bash
# Interactive mode
python phishing_client.py --interactive

# Analyze single URL
python phishing_client.py --url "https://suspicious-site.com"

# Batch analysis
python phishing_client.py --batch "url1.com,url2.com,url3.com"

# Check server health
python phishing_client.py --health
```

### 4. Web Interface
```bash
streamlit run phishing_gui.py
```

## 📊 Model Architecture

### Fusion Model Components
1. **XGBoost**: Gradient boosting with advanced regularization
2. **Random Forest**: Ensemble of decision trees
3. **Gradient Boosting**: Sequential boosting algorithm
4. **Logistic Regression**: Linear classification with regularization
5. **SVM**: Support Vector Machine with RBF kernel

### Ensemble Methods
- **Voting Classifier**: Soft voting for probability-based decisions
- **Stacking Classifier**: Meta-learning with cross-validation
- **Weighted Ensemble**: Performance-based weighted combination

### Feature Engineering
The system extracts 50+ features including:
- URL length and structure
- Domain characteristics (age, SSL, TLD)
- Character frequency analysis
- Suspicious pattern detection
- Brand impersonation analysis
- Typosquatting detection
- Entropy and statistical measures

## 🔧 Usage Examples

### Server Commands
```bash
# Start server with custom settings
python phishing_server.py --host 192.168.1.100 --port 8080 --max-connections 20

# Start server in background
nohup python phishing_server.py > server.log 2>&1 &
```

### Client Commands
```bash
# Connect to remote server
python phishing_client.py --host 192.168.1.100 --port 8080 --interactive

# Analyze multiple URLs
python phishing_client.py --batch "google.com,facebook.com,paypal.com"

# Get server statistics
python phishing_client.py --stats
```

### Interactive Client Mode
```
> analyze https://suspicious-site.com
> batch google.com,facebook.com,paypal.com
> health
> stats
> quit
```

## 📈 Performance

### Model Performance (Typical Results)
- **Accuracy**: 98%+
- **Precision**: 94%+
- **Recall**: 96%+
- **F1-Score**: 95%+
- **ROC-AUC**: 0.98+

### Server Performance
- **Concurrent connections**: 10+ (configurable)
- **Response time**: < 2 seconds per URL
- **Batch processing**: 100 URLs per request
- **Uptime monitoring**: Built-in health checks

## 🔍 Analysis Features

### Risk Assessment
- **Risk Score**: 0-100 scale
- **Risk Levels**: Minimal, Low, Medium, High, Critical
- **Confidence**: Probability-based predictions
- **Processing Time**: Performance metrics

### Detection Capabilities
- **Known phishing URLs**: Database matching
- **Typosquatting**: Brand name variations
- **Suspicious TLDs**: .tk, .ml, .ga, etc.
- **IP addresses**: Direct IP usage
- **URL shorteners**: Link masking detection
- **SSL issues**: Certificate validation
- **Domain age**: New domain detection
- **Brand impersonation**: Official site comparison

## 🛡️ Security Features

### Real-time Protection
- **Instant analysis**: Sub-second response times
- **Batch processing**: Multiple URL analysis
- **Continuous monitoring**: Server health checks
- **Error handling**: Graceful failure recovery

### Educational Content
- **Risk explanations**: Detailed analysis reasons
- **Safe alternatives**: Official site suggestions
- **Best practices**: Phishing prevention tips
- **Visual indicators**: Color-coded risk levels

## 📁 Project Structure

```
Phishing_python_project/
├── advanced_phishing_model.py    # Advanced fusion model
├── phishing_server.py            # Server application
├── phishing_client.py            # Client application
├── phishing_analyzer.py          # Basic URL analyzer
├── phishing_gui.py              # Web interface
├── train_advanced_model.py      # Model training script
├── url_checker.py               # Command-line tool
├── phishing_dataset.csv         # Training dataset
├── requirements.txt             # Dependencies
├── README.md                   # This file
└── run_app.bat                 # Windows startup script
```

## 🔧 Configuration

### Server Configuration
- **Host**: Default 0.0.0.0 (all interfaces)
- **Port**: Default 5000
- **Max Connections**: Default 10
- **Timeout**: 10 seconds per request

### Model Configuration
- **Feature Selection**: Top 30 features
- **Cross-validation**: 5-fold
- **Random State**: 42 (reproducible results)
- **Test Split**: 20% for evaluation

## 🚨 Troubleshooting

### Common Issues

1. **Model not found**
   ```bash
   python train_advanced_model.py
   ```

2. **Server connection refused**
   ```bash
   # Check if server is running
   python phishing_client.py --health
   ```

3. **Dataset not found**
   - Ensure `phishing_dataset.csv` is in the project directory
   - Check column names (URL/url, Label/label)

4. **Dependencies missing**
   ```bash
   pip install -r requirements.txt
   ```

### Performance Optimization

1. **Large datasets**: Increase memory allocation
2. **High traffic**: Adjust max_connections
3. **Slow responses**: Check network connectivity
4. **Memory issues**: Reduce batch size

## 📊 Monitoring

### Server Statistics
- Total requests processed
- Success/failure rates
- Active connections
- Uptime monitoring
- Response time metrics

### Health Checks
- Model availability
- Server status
- Connection health
- Resource usage

## 🔄 API Reference

### Server Endpoints

#### Analyze URL
```json
{
  "type": "analyze",
  "url": "https://example.com"
}
```

#### Batch Analysis
```json
{
  "type": "batch_analyze",
  "urls": ["url1.com", "url2.com", "url3.com"]
}
```

#### Health Check
```json
{
  "type": "health"
}
```

#### Get Statistics
```json
{
  "type": "stats"
}
```

### Response Format
```json
{
  "status": "success",
  "url": "https://example.com",
  "analysis": {
    "basic": {
      "risk_score": 75,
      "risk_level": "High Risk",
      "reasons": ["Suspicious TLD", "New domain"],
      "safe_url": "https://official-site.com",
      "recommendation": "Avoid this URL"
    },
    "advanced": {
      "prediction": 1,
      "probability": 0.85,
      "is_phishing": true
    },
    "combined": {
      "risk_score": 78.5,
      "risk_level": "High Risk",
      "processing_time": 1.2
    }
  },
  "timestamp": "2024-01-01T12:00:00"
}
```

## 🤝 Contributing

1. Fork the repository
2. Create a feature branch
3. Make your changes
4. Add tests if applicable
5. Submit a pull request

## 📄 License

This project is licensed under the MIT License - see the LICENSE file for details.

## 🙏 Acknowledgments

- Dataset providers for phishing URL collections
- Open-source community for machine learning libraries
- Security researchers for phishing detection insights

## 📞 Support

For issues and questions:
1. Check the troubleshooting section
2. Review the logs in `phishing_server.log`
3. Test with the health check command
4. Create an issue with detailed information

---

**⚠️ Disclaimer**: This tool is designed to help identify potential phishing websites but should not be the only security measure. Always verify suspicious URLs through official channels and exercise caution when sharing sensitive information online.
