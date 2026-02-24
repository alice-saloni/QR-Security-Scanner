/**
 * Client-side QR code decoding using jsQR.
 *
 * Decodes QR codes from image files or video frames
 * before sending the payload to the backend for analysis.
 */

import jsQR from "jsqr";

/**
 * Decode a QR code from an image file.
 * @param {File} file - Image file to decode.
 * @returns {Promise<string|null>} Decoded text, or null if not found.
 */
export function decodeFromFile(file) {
  return new Promise((resolve, reject) => {
    const img = new Image();
    img.onload = () => {
      const canvas = document.createElement("canvas");
      canvas.width = img.width;
      canvas.height = img.height;
      const ctx = canvas.getContext("2d");
      ctx.drawImage(img, 0, 0);
      const imageData = ctx.getImageData(0, 0, canvas.width, canvas.height);
      const code = jsQR(imageData.data, imageData.width, imageData.height);
      resolve(code ? code.data : null);
    };
    img.onerror = () => reject(new Error("Failed to load image"));
    img.src = URL.createObjectURL(file);
  });
}

/**
 * Decode a QR code from a video frame (canvas ImageData).
 * @param {ImageData} imageData - Video frame image data.
 * @returns {string|null} Decoded text, or null if not found.
 */
export function decodeFromFrame(imageData) {
  const code = jsQR(imageData.data, imageData.width, imageData.height);
  return code ? code.data : null;
}
