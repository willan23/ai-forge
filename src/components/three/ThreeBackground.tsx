'use client';

import { useEffect, useRef } from 'react';
import * as THREE from 'three';

export function ThreeBackground() {
  const containerRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    const container = containerRef.current;
    if (!container) return;

    const prefersReducedMotion =
      typeof window !== 'undefined' &&
      window.matchMedia('(prefers-reduced-motion: reduce)').matches;

    let renderer: THREE.WebGLRenderer | null = null;
    try {
      renderer = new THREE.WebGLRenderer({ alpha: true, antialias: true, powerPreference: 'high-performance' });
    } catch {
      return;
    }

    const scene = new THREE.Scene();
    const camera = new THREE.PerspectiveCamera(
      75,
      window.innerWidth / window.innerHeight,
      0.1,
      1000
    );
    camera.position.z = 260;

    renderer.setSize(window.innerWidth, window.innerHeight);
    renderer.setPixelRatio(Math.min(window.devicePixelRatio, 1.5));
    container.appendChild(renderer.domElement);

    const particleCount = 360;
    const geometry = new THREE.BufferGeometry();
    const positions = new Float32Array(particleCount * 3);
    const colors = new Float32Array(particleCount * 3);
    const initialPositions: Array<{ x: number; y: number; z: number; speed: number }> = [];

    const teal = new THREE.Color('#14b8a6');
    const cyan = new THREE.Color('#22d3ee');
    const indigo = new THREE.Color('#60a5fa');

    for (let i = 0; i < particleCount; i++) {
      const i3 = i * 3;
      const x = (Math.random() - 0.5) * 820;
      const y = (Math.random() - 0.5) * 820;
      const z = (Math.random() - 0.5) * 760;

      positions[i3] = x;
      positions[i3 + 1] = y;
      positions[i3 + 2] = z;

      const palette = i % 5 === 0 ? indigo : i % 2 === 0 ? cyan : teal;
      colors[i3] = palette.r;
      colors[i3 + 1] = palette.g;
      colors[i3 + 2] = palette.b;

      initialPositions.push({ x, y, z, speed: 0.25 + Math.random() * 0.65 });
    }

    geometry.setAttribute('position', new THREE.BufferAttribute(positions, 3));
    geometry.setAttribute('color', new THREE.BufferAttribute(colors, 3));

    const matCanvas = document.createElement('canvas');
    matCanvas.width = 24;
    matCanvas.height = 24;
    const matCtx = matCanvas.getContext('2d');
    if (matCtx) {
      const gradient = matCtx.createRadialGradient(12, 12, 0, 12, 12, 12);
      gradient.addColorStop(0, 'rgba(255, 255, 255, 1)');
      gradient.addColorStop(0.28, 'rgba(34, 211, 238, 0.9)');
      gradient.addColorStop(0.65, 'rgba(20, 184, 166, 0.28)');
      gradient.addColorStop(1, 'rgba(0, 0, 0, 0)');
      matCtx.fillStyle = gradient;
      matCtx.fillRect(0, 0, 24, 24);
    }

    const spriteTexture = new THREE.CanvasTexture(matCanvas);
    const material = new THREE.PointsMaterial({
      size: 4.5,
      transparent: true,
      opacity: 0.85,
      vertexColors: true,
      depthWrite: false,
      blending: THREE.AdditiveBlending,
      map: spriteTexture,
    });

    const particleSystem = new THREE.Points(geometry, material);
    scene.add(particleSystem);

    let mouseX = 0;
    let mouseY = 0;
    let targetX = 0;
    let targetY = 0;
    let scrollY = 0;

    const handleMouseMove = (event: MouseEvent) => {
      targetX = (event.clientX - window.innerWidth / 2) * 0.08;
      targetY = (event.clientY - window.innerHeight / 2) * 0.08;
    };

    const handleScroll = () => {
      scrollY = window.scrollY;
    };

    const handleResize = () => {
      if (!renderer) return;
      camera.aspect = window.innerWidth / window.innerHeight;
      camera.updateProjectionMatrix();
      renderer.setSize(window.innerWidth, window.innerHeight);
    };

    window.addEventListener('mousemove', handleMouseMove, { passive: true });
    window.addEventListener('scroll', handleScroll, { passive: true });
    window.addEventListener('resize', handleResize);

    const startMs = performance.now();
    let lastFrameMs = 0;
    let rafId = 0;

    const renderFrame = (nowMs: number) => {
      if (!renderer) return;
      if (!prefersReducedMotion && document.visibilityState === 'hidden') {
        rafId = window.requestAnimationFrame(renderFrame);
        return;
      }
      if (!prefersReducedMotion && nowMs - lastFrameMs < 30 && lastFrameMs !== 0) {
        rafId = window.requestAnimationFrame(renderFrame);
        return;
      }
      lastFrameMs = nowMs;

      const elapsedTime = (nowMs - startMs) * 0.001;

      mouseX += (targetX - mouseX) * 0.05;
      mouseY += (targetY - mouseY) * 0.05;

      particleSystem.rotation.y = elapsedTime * 0.02 + mouseX * 0.002;
      particleSystem.rotation.x = elapsedTime * 0.012 + mouseY * 0.002;
      particleSystem.position.z = scrollY * 0.08;

      if (!prefersReducedMotion) {
        const posAttr = geometry.attributes.position as THREE.BufferAttribute;
        const arr = posAttr.array as Float32Array;
        for (let i = 0; i < particleCount; i++) {
          const i3 = i * 3;
          const initial = initialPositions[i];
          arr[i3 + 1] =
            initial.y + Math.sin(elapsedTime * initial.speed + initial.x * 0.04) * 7.5;
          arr[i3] =
            initial.x + Math.cos(elapsedTime * initial.speed * 0.5 + initial.y * 0.04) * 4;
        }
        posAttr.needsUpdate = true;
      }

      renderer.render(scene, camera);

      if (!prefersReducedMotion) {
        rafId = window.requestAnimationFrame(renderFrame);
      }
    };

    renderFrame(startMs);

    return () => {
      if (rafId) {
        window.cancelAnimationFrame(rafId);
      }
      window.removeEventListener('mousemove', handleMouseMove);
      window.removeEventListener('scroll', handleScroll);
      window.removeEventListener('resize', handleResize);

      if (renderer && renderer.domElement.parentElement === container) {
        container.removeChild(renderer.domElement);
      }

      geometry.dispose();
      material.dispose();
      spriteTexture.dispose();
      renderer?.dispose();
    };
  }, []);

  return <div ref={containerRef} className="three-bg-container" aria-hidden="true" />;
}
