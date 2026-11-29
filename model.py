from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression

# Training examples
messages = [
    "Congratulations you won a free prize click now",
    "Your bank account is suspended verify your KYC",
    "Send OTP to claim your reward",
    "You won lottery claim your money now",
    "Urgent click this link to verify your account",
    "Get free gift by clicking this link",
    "Send money immediately to receive your prize",
    "Your password will expire verify now",

    "Hello how are you",
    "Meeting scheduled for tomorrow",
    "Please submit your college assignment",
    "Happy birthday have a wonderful day",
    "Your class starts at ten in the morning",
    "Can we meet at the library",
    "Please call me when you are free",
    "Thank you for helping me"
]

labels = [
    1, 1, 1, 1, 1, 1, 1, 1,
    0, 0, 0, 0, 0, 0, 0, 0
]

# Convert text into numerical features
vectorizer = TfidfVectorizer()
X = vectorizer.fit_transform(messages)

# Train ML model
model = LogisticRegression()
model.fit(X, labels)

def predict_message(text):
    text_vector = vectorizer.transform([text])
    prediction = model.predict(text_vector)[0]
    probability = model.predict_proba(text_vector)[0]

    scam_probability = probability[1] * 100

    if prediction == 1:
        return "Potential Scam", scam_probability
    else:
        return "Likely Legitimate", scam_probability