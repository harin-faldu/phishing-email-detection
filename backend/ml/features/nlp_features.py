import re
import nltk
from sklearn.feature_extraction.text import TfidfVectorizer, ENGLISH_STOP_WORDS

_lemmatizer = None


def _get_lemmatizer():
    global _lemmatizer
    if _lemmatizer is None:
        try:
            nltk.download('wordnet', quiet=True)
            nltk.download('omw-1.4', quiet=True)
            from nltk.stem import WordNetLemmatizer
            _lemmatizer = WordNetLemmatizer()
        except Exception:
            _lemmatizer = False
    return _lemmatizer


def nlp_clean_text(text: str) -> str:
    """
    Preprocesses raw text for NLP: lowercases, strips special characters,
    normalizes whitespace, and applies lemmatization.
    """
    if not isinstance(text, str):
        return ""
    text = text.lower()
    text = re.sub(r'[^a-z0-9\s]', ' ', text)
    text = re.sub(r'\s+', ' ', text).strip()

    lemmatizer = _get_lemmatizer()
    if lemmatizer and hasattr(lemmatizer, 'lemmatize'):
        try:
            tokens = text.split()
            text = ' '.join(lemmatizer.lemmatize(token) for token in tokens)
        except Exception:
            pass

    return text


def get_stop_words():
    """
    Returns extended English stop words including lemmatized artifacts ('ha', 'wa')
    to prevent scikit-learn InconsistentStopWords warnings during preprocessing.
    """
    return list(frozenset(ENGLISH_STOP_WORDS).union({'ha', 'wa'}))


def build_tfidf_vectorizer(max_features: int = 4000) -> TfidfVectorizer:
    """
    Constructs an optimized TF-IDF vectorizer with unigram + bigram support.
    """
    return TfidfVectorizer(
        preprocessor=nlp_clean_text,
        ngram_range=(1, 2),
        max_features=max_features,
        stop_words=get_stop_words(),
        sublinear_tf=True,
        min_df=3,
        max_df=0.95
    )
