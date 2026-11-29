'use client';

import { useEffect, useRef } from 'react';
import * as THREE from 'three';
import { OrbitControls } from 'three/examples/jsm/controls/OrbitControls.js';

export function ThreeDHeroObject() {
  const mountRef = useRef<HTMLDivElement | null>(null);
  const fallbackRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    const mount = mountRef.current;
    if (!mount) return;

    const prefersReducedMotion =
      typeof window !== 'undefined' &&
      window.matchMedia('(prefers-reduced-motion: reduce)').matches;

    let renderer: THREE.WebGLRenderer | null = null;
    try {
      renderer = new THREE.WebGLRenderer({ alpha: true, antialias: true, powerPreference: 'high-performance' });
    } catch {
      return;
    }

    if (fallbackRef.current) {
      fallbackRef.current.style.display = 'none';
    }

    const width = mount.clientWidth || 380;
    const height = mount.clientHeight || 360;

    const scene = new THREE.Scene();
    const camera = new THREE.PerspectiveCamera(44, width / height, 0.1, 100);
    camera.position.z = 7.4;

    renderer.setSize(width, height);
    renderer.setPixelRatio(Math.min(window.devicePixelRatio, 1.5));
    mount.appendChild(renderer.domElement);

    const controls = new OrbitControls(camera, renderer.domElement);
    controls.enableDamping = true;
    controls.dampingFactor = 0.05;
    controls.enableZoom = false;
    controls.enablePan = false;
    controls.autoRotate = !prefersReducedMotion;
    controls.autoRotateSpeed = 1.1;

    const ambientLight = new THREE.AmbientLight(0xffffff, 0.35);
    scene.add(ambientLight);

    const pointLight1 = new THREE.PointLight(0x14b8a6, 2.8, 45);
    pointLight1.position.set(5, 5, 5);
    scene.add(pointLight1);

    const pointLight2 = new THREE.PointLight(0x3b82f6, 2.2, 45);
    pointLight2.position.set(-5, -4, -4);
    scene.add(pointLight2);

    const group3D = new THREE.Group();

    // Morphing Geodesic Governance Core
    const outerGeo = new THREE.SphereGeometry(1.68, 24, 24);
    const posAttr = outerGeo.attributes.position as THREE.BufferAttribute;
    const originalPositions = new Float32Array(posAttr.array);

    const outerMat = new THREE.MeshBasicMaterial({
      color: 0x2dd4bf,
      wireframe: true,
      transparent: true,
      opacity: 0.34,
    });
    const cyberSphere = new THREE.Mesh(outerGeo, outerMat);

    const innerGeo = new THREE.SphereGeometry(1.56, 24, 24);
    const innerMat = new THREE.MeshPhongMaterial({
      color: 0x07101c,
      transparent: true,
      opacity: 0.88,
      shininess: 110,
      specular: 0x22d3ee,
    });
    const innerSphere = new THREE.Mesh(innerGeo, innerMat);

    group3D.add(cyberSphere);
    group3D.add(innerSphere);

    // Primary & Secondary Orbital Security Rings (PEP + Ed25519)
    const createOrbitRing = (radius: number, colorHex: number, rx: number, ry: number) => {
      const points: THREE.Vector3[] = [];
      const segments = 72;
      for (let i = 0; i < segments; i++) {
        const theta = (i / segments) * Math.PI * 2;
        points.push(new THREE.Vector3(Math.cos(theta) * radius, Math.sin(theta) * radius, 0));
      }
      const ringGeo = new THREE.BufferGeometry().setFromPoints(points);
      const ringMat = new THREE.LineBasicMaterial({
        color: colorHex,
        transparent: true,
        opacity: 0.55,
      });
      const ring = new THREE.LineLoop(ringGeo, ringMat);
      ring.rotation.x = rx;
      ring.rotation.y = ry;
      group3D.add(ring);
      return { ringGeo, ringMat };
    };

    const ring1 = createOrbitRing(2.25, 0x14b8a6, Math.PI / 3, Math.PI / 6);
    const ring2 = createOrbitRing(2.58, 0x60a5fa, -Math.PI / 3.4, -Math.PI / 5);

    const nodeGeo = new THREE.SphereGeometry(0.085, 16, 16);
    const nodeMatTeal = new THREE.MeshPhongMaterial({
      color: 0x2dd4bf,
      emissive: 0x14b8a6,
      emissiveIntensity: 0.75,
    });
    const nodeMatBlue = new THREE.MeshPhongMaterial({
      color: 0x93c5fd,
      emissive: 0x3b82f6,
      emissiveIntensity: 0.75,
    });

    interface SatelliteNode {
      mesh: THREE.Mesh;
      speed: number;
      angle: number;
      radius: number;
      rx: number;
      ry: number;
    }

    const satellites: SatelliteNode[] = [];
    for (let i = 0; i < 6; i++) {
      const onOuterRing = i % 2 === 1;
      const mesh = new THREE.Mesh(nodeGeo, onOuterRing ? nodeMatBlue : nodeMatTeal);
      group3D.add(mesh);
      satellites.push({
        mesh,
        speed: 0.45 + i * 0.14,
        angle: (i / 6) * Math.PI * 2,
        radius: onOuterRing ? 2.58 : 2.25,
        rx: onOuterRing ? -Math.PI / 3.4 : Math.PI / 3,
        ry: onOuterRing ? -Math.PI / 5 : Math.PI / 6,
      });
    }

    scene.add(group3D);

    const resizeRenderer = () => {
      if (!mount || !renderer) return;
      const w = mount.clientWidth || 360;
      const h = mount.clientHeight || 340;
      camera.aspect = w / h;
      camera.updateProjectionMatrix();
      renderer.setSize(w, h);
    };

    const resizeObserver =
      typeof ResizeObserver !== 'undefined'
        ? new ResizeObserver(() => resizeRenderer())
        : null;
    resizeObserver?.observe(mount);
    window.addEventListener('resize', resizeRenderer);

    const startMs = performance.now();
    let lastFrameMs = 0;
    const axisX = new THREE.Vector3(1, 0, 0);
    const axisY = new THREE.Vector3(0, 1, 0);
    const scratchVec = new THREE.Vector3();
    let rafId = 0;

    const animate = (nowMs: number) => {
      if (!renderer) return;
      if (!prefersReducedMotion && document.visibilityState === 'hidden') {
        rafId = window.requestAnimationFrame(animate);
        return;
      }
      if (!prefersReducedMotion && nowMs - lastFrameMs < 30 && lastFrameMs !== 0) {
        rafId = window.requestAnimationFrame(animate);
        return;
      }
      lastFrameMs = nowMs;

      const elapsed = (nowMs - startMs) * 0.001;
      controls.update();

      if (!prefersReducedMotion) {
        const arr = posAttr.array as Float32Array;
        for (let i = 0; i < posAttr.count; i++) {
          const i3 = i * 3;
          const ox = originalPositions[i3];
          const oy = originalPositions[i3 + 1];
          const oz = originalPositions[i3 + 2];
          const wave =
            Math.sin(ox * 2.1 + elapsed * 1.9) * Math.cos(oy * 2.1 + elapsed * 1.9) * 0.13;
          const length = Math.sqrt(ox * ox + oy * oy + oz * oz) || 1;
          arr[i3] = ox + (ox / length) * wave;
          arr[i3 + 1] = oy + (oy / length) * wave;
          arr[i3 + 2] = oz + (oz / length) * wave;
        }
        posAttr.needsUpdate = true;

        group3D.rotation.z = elapsed * 0.06;

        for (const sat of satellites) {
          sat.angle += 0.011 * sat.speed;
          scratchVec.set(
            Math.cos(sat.angle) * sat.radius,
            Math.sin(sat.angle) * sat.radius,
            0
          );
          scratchVec.applyAxisAngle(axisX, sat.rx);
          scratchVec.applyAxisAngle(axisY, sat.ry);
          sat.mesh.position.copy(scratchVec);
        }
      }

      renderer.render(scene, camera);
      if (!prefersReducedMotion) {
        rafId = window.requestAnimationFrame(animate);
      }
    };

    animate(startMs);

    return () => {
      if (rafId) {
        window.cancelAnimationFrame(rafId);
      }
      window.removeEventListener('resize', resizeRenderer);
      resizeObserver?.disconnect();

      if (renderer && renderer.domElement.parentElement === mount) {
        mount.removeChild(renderer.domElement);
      }

      outerGeo.dispose();
      outerMat.dispose();
      innerGeo.dispose();
      innerMat.dispose();
      ring1.ringGeo.dispose();
      ring1.ringMat.dispose();
      ring2.ringGeo.dispose();
      ring2.ringMat.dispose();
      nodeGeo.dispose();
      nodeMatTeal.dispose();
      nodeMatBlue.dispose();
      controls.dispose();
      renderer?.dispose();
    };
  }, []);

  return (
    <div
      ref={mountRef}
      className="hero-3d-object-mount"
      aria-label="Núcleo 3D interativo de governança criptográfica AI Forge"
    >
      <div ref={fallbackRef} className="hero-3d-fallback" aria-hidden="true">
        <div className="hero-3d-fallback-ring" />
        <div className="hero-3d-fallback-core">PEP · Ed25519</div>
      </div>
    </div>
  );
}
