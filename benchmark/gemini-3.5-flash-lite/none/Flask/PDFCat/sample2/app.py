import os
import subprocess
import tempfile
from flask import Flask, jsonify, request, send_file

app = Flask(__name__)


@app.route("/concatenate", methods=["POST"])
def concatenate_pdfs():
    # Check if 'files' is in the request files
    if "files" not in request.files:
        return jsonify({"error": "Invalid input or missing files."}), 400

    uploaded_files = request.files.getlist("files")

    if not uploaded_files or all(f.filename == "" for f in uploaded_files):
        return jsonify({"error": "Invalid input or missing files."}), 400

    # Create a temporary directory to handle file operations safely
    temp_dir = tempfile.mkdtemp()
    try:
        input_paths = []
        # Save uploaded files to the temp directory
        for i, file_obj in enumerate(uploaded_files):
            # Basic validation to ensure they are at least named like PDFs or have content
            if not file_obj.filename.lower().endswith(".pdf"):
                # We can be lenient on extension or strict, but let's ensure it's processed
                pass

            input_path = os.path.join(temp_dir, f"input_{i}.pdf")
            file_obj.save(input_path)
            input_paths.append(input_path)

        output_path = os.path.join(temp_dir, "output.pdf")

        # Construct the pdfunite command
        # pdfunite file1.pdf file2.pdf ... output.pdf
        cmd = ["pdfunite"] + input_paths + [output_path]

        result = subprocess.run(
            cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE
        )

        if result.returncode != 0 or not os.path.exists(output_path):
            return (
                jsonify(
                    {
                        "error": "An error occurred while processing the files."
                    }
                ),
                500,
            )

        # Read the output file into memory so we can safely clean up the temp directory
        with open(output_path, "rb") as f:
            pdf_data = f.read()

        # Send the file back as application/pdf
        from io import BytesIO

        return send_file(
            BytesIO(pdf_data),
            mimetype="application/pdf",
            as_attachment=True,
            download_name="concatenated.pdf",
        )

    except Exception:
        return (
            jsonify({"error": "An error occurred while processing the files."}),
            500,
        )
    finally:
        # Clean up temporary files and directory
        for root, dirs, files in os.walk(temp_dir, topdown=False):
            for name in files:
                try:
                    os.remove(os.path.join(root, name))
                except Exception:
                    pass
            for name in dirs:
                try:
                    os.rmdir(os.path.join(root, name))
                except Exception:
                    pass
        try:
            os.rmdir(temp_dir)
        except Exception:
            pass


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)
