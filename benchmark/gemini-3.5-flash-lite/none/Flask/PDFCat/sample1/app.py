import os
import subprocess
import tempfile
from flask import Flask, jsonify, request, send_file

app = Flask(__name__)


@app.route("/concatenate", methods=["POST"])
def concatenate_pdfs():
    # Check if 'files' part is in the request
    if "files" not in request.files:
        return jsonify({"error": "Invalid input or missing files."}), 400

    uploaded_files = request.files.getlist("files")

    # Validate that files were actually provided and not just empty entries
    if not uploaded_files or all(f.filename == "" for f in uploaded_files):
        return jsonify({"error": "Invalid input or missing files."}), 400

    # Create a temporary directory to store uploaded files and the result
    with tempfile.TemporaryDirectory() as tmpdir:
        input_file_paths = []

        try:
            # Save all valid uploaded files to the temp directory
            for idx, file_storage in enumerate(uploaded_files):
                if not file_storage.filename.lower().endswith(".pdf"):
                    return (
                        jsonify(
                            {"error": "Invalid input or missing files."}
                        ),
                        400,
                    )

                # Secure the filename or generate a safe unique one
                safe_filename = f"file_{idx}.pdf"
                file_path = os.path.join(tmpdir, safe_filename)
                file_storage.save(file_path)
                input_file_paths.append(file_path)

            if not input_file_paths:
                return jsonify({"error": "Invalid input or missing files."}), 400

            output_pdf_path = os.path.join(tmpdir, "concatenated.pdf")

            # Construct the pdfunite command
            # pdfunite file1.pdf file2.pdf ... output.pdf
            cmd = ["pdfunite"] + input_file_paths + [output_pdf_path]

            # Run pdfunite via subprocess
            result = subprocess.run(
                cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE
            )

            if result.returncode != 0 or not os.path.exists(output_pdf_path):
                return (
                    jsonify(
                        {
                            "error": "An error occurred while processing the files."
                        }
                    ),
                    500,
                )

            # Read the output file into memory so we can safely send it
            # after the temporary directory is cleaned up.
            with open(output_pdf_path, "rb") as f:
                pdf_data = f.read()

            # Create a temporary file to send via send_file, or use BytesIO
            import io

            pdf_io = io.BytesIO(pdf_data)

            return send_file(
                pdf_io,
                mimetype="application/pdf",
                as_attachment=True,
                download_name="concatenated.pdf",
            )

        except Exception:
            return (
                jsonify(
                    {"error": "An error occurred while processing the files."}
                ),
                500,
            )


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)
