import React, { useState } from "react";
import { decodeFromFile } from "../utils/qrDecode";

/**
 * FileUploader component - drag & drop zone for uploading QR code images.
 * Decodes client-side with jsQR before sending to backend.
 */
function FileUploader({ onDecode, onFileSelected }) {
  const [status, setStatus] = useState("");

  async function handleChange(e) {
    const file = e.target.files[0];
    if (!file) return;

    setStatus("Decoding QR code from image...");

    try {
      const decoded = await decodeFromFile(file);
      if (decoded) {
        setStatus(`Decoded: ${decoded.substring(0, 80)}${decoded.length > 80 ? "..." : ""}`);
        onDecode(decoded);
      } else {
        setStatus("No QR code found client-side. Uploading to backend for analysis...");
        if (onFileSelected) onFileSelected(file);
      }
    } catch (err) {
      setStatus("Error reading image file.");
    }
  }

  return (
    <div>
      <div className="file-upload-zone">
        <span className="upload-icon">{"\uD83D\uDCC1"}</span>
        <p>Drag & drop a QR code image here, or <span className="browse-text">browse files</span></p>
        <p style={{ fontSize: "0.75rem", color: "#4a4a6a", marginTop: "0.4rem" }}>Supports PNG, JPEG, BMP, GIF</p>
        <input type="file" accept="image/*" onChange={handleChange} />
      </div>
      {status && <div className="file-status">{status}</div>}
    </div>
  );
}

export default FileUploader;
