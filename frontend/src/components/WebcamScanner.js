import React, { useRef, useEffect, useState, useCallback } from "react";
import { decodeFromFrame } from "../utils/qrDecode";

/**
 * WebcamScanner component - captures video from the user's webcam
 * and continuously scans frames for QR codes using jsQR.
 *
 * Props:
 *   onDecode(text: string) - called when a QR code is detected.
 */
function WebcamScanner({ onDecode }) {
  const videoRef = useRef(null);
  const canvasRef = useRef(null);
  const [error, setError] = useState(null);
  const [scanning, setScanning] = useState(true);
  const streamRef = useRef(null);
  const cancelledRef = useRef(false);

  const stopCamera = useCallback(() => {
    if (streamRef.current) {
      streamRef.current.getTracks().forEach((t) => t.stop());
      streamRef.current = null;
    }
    setScanning(false);
  }, []);

  // Store onDecode in a ref so the effect doesn't re-run when it changes
  const onDecodeRef = useRef(onDecode);
  onDecodeRef.current = onDecode;

  useEffect(() => {
    let animationId;
    cancelledRef.current = false;

    async function startCamera() {
      let stream;
      try {
        stream = await navigator.mediaDevices.getUserMedia({
          video: { facingMode: "environment" },
        });
      } catch (err) {
        if (!cancelledRef.current) {
          setError("Could not access camera. Please allow camera permissions.");
        }
        return;
      }

      // If the component unmounted while we were awaiting, clean up immediately
      if (cancelledRef.current) {
        stream.getTracks().forEach((t) => t.stop());
        return;
      }

      streamRef.current = stream;
      const video = videoRef.current;
      if (!video) return;

      video.srcObject = stream;

      // Await play() and catch the interruption error gracefully
      try {
        await video.play();
      } catch (playErr) {
        // "AbortError" is expected when the component re-mounts (StrictMode)
        // or the user switches tabs before playback starts.
        if (playErr.name !== "AbortError") {
          console.error("Video play failed:", playErr);
        }
        return;
      }

      if (cancelledRef.current) return;

      function tick() {
        if (cancelledRef.current || !videoRef.current || !canvasRef.current) return;

        const vid = videoRef.current;
        const canvas = canvasRef.current;

        if (vid.readyState === vid.HAVE_ENOUGH_DATA) {
          canvas.width = vid.videoWidth;
          canvas.height = vid.videoHeight;
          const ctx = canvas.getContext("2d");
          ctx.drawImage(vid, 0, 0, canvas.width, canvas.height);
          const imageData = ctx.getImageData(0, 0, canvas.width, canvas.height);
          const decoded = decodeFromFrame(imageData);
          if (decoded) {
            stopCamera();
            onDecodeRef.current(decoded);
            return;
          }
        }
        animationId = requestAnimationFrame(tick);
      }
      animationId = requestAnimationFrame(tick);
    }

    startCamera();

    return () => {
      cancelledRef.current = true;
      cancelAnimationFrame(animationId);
      if (streamRef.current) {
        streamRef.current.getTracks().forEach((t) => t.stop());
        streamRef.current = null;
      }
    };
  }, [stopCamera]);

  if (error) {
    return <div className="error-msg">{error}</div>;
  }

  return (
    <div className="webcam-container">
      <video ref={videoRef} muted playsInline />
      <canvas ref={canvasRef} />
      {scanning && (
        <div className="webcam-hint">
          <span className="pulse-dot" />
          Scanning for QR codes...
        </div>
      )}
    </div>
  );
}

export default WebcamScanner;
