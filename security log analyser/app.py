from flask import Flask, render_template, request

from analyzer import analyze_log

app = Flask(__name__)


@app.route("/")
def home():
    return render_template("index.html")


@app.route("/analyze", methods=["POST"])
def analyze():

    # Check whether a file was uploaded
    if "logfile" not in request.files:
        return render_template(
            "index.html",
            error="Please select a log file."
        )

    logfile = request.files["logfile"]

    # Check empty filename
    if logfile.filename == "":
        return render_template(
            "index.html",
            error="No file selected. Please choose a log file."
        )

    # Allow only text/log files
    allowed_extensions = [".txt", ".log"]

    filename = logfile.filename.lower()

    if not any(filename.endswith(ext) for ext in allowed_extensions):
        return render_template(
            "index.html",
            error="Invalid file type. Please upload a .txt or .log file."
        )

    try:

        # Read uploaded file
        content = logfile.read().decode("utf-8")

    except UnicodeDecodeError:

        return render_template(
            "index.html",
            error="Unable to read the file. Please upload a UTF-8 text log file."
        )

    # Check empty file
    if not content.strip():

        return render_template(
            "index.html",
            error="The uploaded file is empty."
        )

    try:

        # Analyze log
        result = analyze_log(content)

    except Exception as e:

        print("Analysis Error:", e)

        return render_template(
            "index.html",
            error="The log file could not be analyzed. Please check its format."
        )

    # Check whether any valid logs were found
    if result["valid_lines"] == 0:

        return render_template(
            "index.html",
            error=(
                "No valid security log entries were found. "
                "Please upload a supported log format."
            )
        )

    return render_template(
        "report.html",
        result=result
    )


if __name__ == "__main__":
    app.run(debug=True)