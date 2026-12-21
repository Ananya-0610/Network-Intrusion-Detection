# \# Network Intrusion Detection System

# 

# A Hybrid Machine Learning-Based Network Intrusion Detection System designed to identify malicious network traffic and detect potential cyber threats using machine learning techniques.

# 

# \## Overview

# 

# Network security is an important aspect of modern digital infrastructure. Traditional security mechanisms may struggle to identify complex and evolving cyber threats.

# 

# This project implements a hybrid machine learning approach combining \*\*Random Forest Classification\*\* and \*\*Isolation Forest Anomaly Detection\*\* to analyse network traffic and identify potential intrusions.

# 

# The system includes a React-based frontend and a FastAPI backend to provide an interface for analysing network traffic and viewing prediction results.

# 

# \## Objectives

# 

# \- Detect malicious network traffic and distinguish it from normal traffic.

# \- Apply machine learning techniques for network intrusion detection.

# \- Combine supervised classification and unsupervised anomaly detection.

# \- Provide an interface to upload and analyse network traffic data.

# \- Display prediction results through an interactive dashboard.

# 

# \## Technologies Used

# 

# | Component | Technologies |

# |---|---|

# | Programming Language | Python, JavaScript |

# | Machine Learning | Scikit-learn |

# | Classification | Random Forest |

# | Anomaly Detection | Isolation Forest |

# | Data Processing | Pandas, NumPy |

# | Backend | FastAPI |

# | Frontend | React.js, Vite, CSS |

# | Dataset | UNSW-NB15 |

# | API Server | Uvicorn |

# 

# \## Machine Learning Approach

# 

# The project uses a hybrid approach:

# 

# \*\*1. Random Forest Classifier\*\*

# 

# A supervised machine learning algorithm used to classify network traffic into normal and malicious categories.

# 

# \*\*2. Isolation Forest\*\*

# 

# An unsupervised anomaly detection algorithm used to identify unusual patterns in network traffic.

# 

# \*\*3. Hybrid Detection\*\*

# 

# The two techniques are integrated into the detection pipeline to combine classification with anomaly-based analysis.

# 

# \## Dataset

# 

# The project uses the \*\*UNSW-NB15 Network Intrusion Detection Dataset\*\*, which contains normal network traffic and different categories of cyber attacks.

# 

# The dataset is used for preprocessing, model development, testing and evaluation.

# 

# Dataset reference: https://research.unsw.edu.au/projects/unsw-nb15-dataset

# 

# \## Project Structure

# 

# ```text

# Network-Intrusion-Detection/

# │

# ├── backend/

# │   ├── main.py

# │   ├── make\_samples.py

# │   ├── requirements.txt

# │   ├── attack\_sample.json

# │   └── normal\_sample.json

# │

# ├── src/

# │   ├── App.jsx

# │   ├── App.css

# │   ├── index.css

# │   ├── main.jsx

# │   └── samples.json

# │

# ├── public/

# ├── index.html

# ├── package.json

# ├── package-lock.json

# ├── vite.config.js

# ├── README.md

# └── .gitignore

# ```

# 

# \## Features

# 

# \- Network traffic analysis using machine learning.

# \- Hybrid Random Forest and Isolation Forest detection pipeline.

# \- FastAPI-based backend services.

# \- React-based interactive frontend.

# \- CSV upload and analysis functionality.

# \- Display of network intrusion prediction results.

# 

# \## Installation and Setup

# 

# \### Prerequisites

# 

# \- Python 3.10 or compatible version

# \- Node.js and npm

# \- Git

# 

# \### 1. Clone the Repository

# 

# ```bash

# git clone https://github.com/Ananya-0610/Network-Intrusion-Detection.git

# cd Network-Intrusion-Detection

# ```

# 

# \### 2. Set Up the Backend

# 

# ```bash

# cd backend

# python -m venv venv

# ```

# 

# Activate the virtual environment on Windows:

# 

# ```powershell

# .\\venv\\Scripts\\Activate.ps1

# ```

# 

# Install the dependencies:

# 

# ```bash

# pip install -r requirements.txt

# ```

# 

# \### 3. Configure Model Files

# 

# The trained model files are not included in this repository because of their size.

# 

# Place the required model files in the `backend/` directory:

# 

# \- `hybrid\_random\_forest.pkl`

# \- `isolation\_forest.pkl`

# \- `preprocessor.pkl`

# 

# Also provide any dataset file required by the backend configuration.

# 

# \### 4. Start the Backend

# 

# From the `backend` directory:

# 

# ```bash

# uvicorn main:app --reload --port 8002

# ```

# 

# \### 5. Set Up the Frontend

# 

# Open another PowerShell terminal and navigate to the project root:

# 

# ```powershell

# cd path\\to\\Network-Intrusion-Detection

# ```

# 

# Install frontend dependencies:

# 

# ```bash

# npm install

# ```

# 

# Start the development server:

# 

# ```bash

# npm run dev

# ```

# 

# Open the local URL displayed by Vite in your browser.

# 

# \*\*Note:\*\* Ensure the frontend API URL matches the backend address and port configured in the project.

# 

# \## API Endpoints

# 

# The FastAPI backend provides endpoints for:

# 

# \- `/predict` – Network traffic prediction.

# \- `/analyze` – Network traffic analysis.

# \- `/analyze-upload` – Analysis of uploaded CSV network traffic data.

# 

# The endpoints accept the input formats defined by the backend implementation.

# 

# \## Model Evaluation

# 

# The models are evaluated using standard classification metrics:

# 

# \- Accuracy

# \- Precision

# \- Recall

# \- F1-score

# 

# Evaluation results should be reported with their corresponding test dataset and experimental setup.

# 

# \## Future Scope

# 

# \- Improve detection of previously unseen attacks.

# \- Explore additional machine learning and deep learning algorithms.

# \- Improve real-time network traffic monitoring.

# \- Enhance model performance and scalability.

# \- Integrate additional security monitoring features.

# 

# \## Author

# 

# \*\*Ananya Sharma\*\*

# 

# BCA Student | Machine Learning \& Cybersecurity Enthusiast

# 

# GitHub: https://github.com/Ananya-0610

# 

# \---

# 

# \*This project was developed as a machine learning-based network intrusion detection system using the UNSW-NB15 dataset.\*

