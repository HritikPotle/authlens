"""Web UI for AuthLens: paste a raw header, get a parsed authentication summary."""
from flask import Flask, render_template, request
from authlens import analyze

app = Flask(__name__)


@app.route("/", methods=["GET", "POST"])
def index():
    raw = request.form.get("header", "")
    result, error = None, None
    if raw.strip():
        try:
            result = analyze(raw)
        except ValueError as exc:
            error = str(exc)
    return render_template("index.html", raw=raw, r=result, error=error)


if __name__ == "__main__":
    app.run(debug=False)
