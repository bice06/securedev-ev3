pipeline {
    agent any

    parameters {
        choice(
            name: 'VERSION',
            choices: ['segura', 'vulnerable'],
            description: 'Versión de la aplicación a construir, analizar y desplegar'
        )
        choice(
            name: 'ZAP_MODE',
            choices: ['full', 'baseline'],
            description: 'Modo de escaneo OWASP ZAP: full (spider + activo) o baseline (pasivo rápido)'
        )
    }

    environment {
        DOCKER_NETWORK = 'devsecops'
        APP_CONTAINER  = 'app-prod'
        REPORT_DIR     = 'reportes'
        ZAP_IMAGE      = 'ghcr.io/zaproxy/zaproxy:stable'
    }

    stages {
        stage('1. Checkout') {
            steps {
                checkout scm
                script {
                    env.GIT_COMMIT_SHORT = sh(script: 'git rev-parse --short HEAD', returnStdout: true).trim()
                    env.GIT_AUTHOR       = sh(script: 'git log -1 --pretty=format:%an', returnStdout: true).trim()
                    env.GIT_MESSAGE      = sh(script: 'git log -1 --pretty=format:%s', returnStdout: true).trim()
                }
                sh '''
                    mkdir -p ${REPORT_DIR}
                    echo "Commit: ${GIT_COMMIT_SHORT} | Autor: ${GIT_AUTHOR} | Mensaje: ${GIT_MESSAGE}"
                '''
            }
        }

        stage('2. Construcción (Build)') {
            steps {
                sh '''
                    docker build --target ${VERSION} \
                        --build-arg BUILD_NUMBER=${BUILD_NUMBER} \
                        --build-arg GIT_COMMIT=${GIT_COMMIT_SHORT} \
                        -t securedev-app:${VERSION}-${BUILD_NUMBER} .

                    docker build --target test \
                        -t securedev-test:${BUILD_NUMBER} .
                '''
            }
        }

        stage('3. SAST - Bandit') {
            steps {
                script {
                    def targetFiles = (params.VERSION == 'vulnerable') ? 'vulnerable/app.py vulnerable/init_db.py' : 'app.py init_db.py'
                    def status = sh(
                        script: "docker run --rm securedev-test:${BUILD_NUMBER} bandit -r ${targetFiles} > ${REPORT_DIR}/bandit.txt 2>&1",
                        returnStatus: true
                    )
                    sh "cat ${REPORT_DIR}/bandit.txt"
                    if (params.VERSION == 'segura' && status != 0) {
                        error("Quality gate SAST falló: Bandit detectó hallazgos en la versión segura.")
                    }
                }
            }
        }

        stage('4. SCA - Dependencias (pip-audit)') {
            steps {
                script {
                    def reqFile = "requirements-${params.VERSION}.txt"
                    def status = sh(
                        script: "docker run --rm securedev-test:${BUILD_NUMBER} pip-audit -r ${reqFile} > ${REPORT_DIR}/pip-audit.txt 2>&1",
                        returnStatus: true
                    )
                    sh "cat ${REPORT_DIR}/pip-audit.txt"
                    if (params.VERSION == 'segura' && status != 0) {
                        error("Quality gate SCA falló: pip-audit detectó vulnerabilidades en ${reqFile}.")
                    }
                }
            }
        }

        stage('5. Pruebas de Seguridad (pytest)') {
            steps {
                script {
                    def status = sh(
                        script: "docker run --rm securedev-test:${BUILD_NUMBER} pytest -v tests/test_security.py > ${REPORT_DIR}/pytest.txt 2>&1",
                        returnStatus: true
                    )
                    sh "cat ${REPORT_DIR}/pytest.txt"
                    if (params.VERSION == 'segura' && status != 0) {
                        error("Quality gate Pruebas falló: alguna prueba de seguridad de pytest no aprobó.")
                    }
                }
            }
        }

        stage('6. Despliegue (Deploy)') {
            steps {
                script {
                    sh "docker rm -f ${APP_CONTAINER} || true"
                    if (params.VERSION == 'segura') {
                        withCredentials([
                            string(credentialsId: 'app-secret-key', variable: 'APP_SECRET_KEY'),
                            string(credentialsId: 'app-admin-password', variable: 'APP_ADMIN_PASSWORD'),
                            string(credentialsId: 'app-alumno-password', variable: 'APP_ALUMNO_PASSWORD')
                        ]) {
                            sh '''
                                docker run -d --name ${APP_CONTAINER} \
                                    --network ${DOCKER_NETWORK} \
                                    -p 5000:5000 \
                                    -e APP_SECRET_KEY="${APP_SECRET_KEY}" \
                                    -e APP_ADMIN_PASSWORD="${APP_ADMIN_PASSWORD}" \
                                    -e APP_ALUMNO_PASSWORD="${APP_ALUMNO_PASSWORD}" \
                                    securedev-app:${VERSION}-${BUILD_NUMBER}
                            '''
                        }
                    } else {
                        sh '''
                            docker run -d --name ${APP_CONTAINER} \
                                --network ${DOCKER_NETWORK} \
                                -p 5000:5000 \
                                securedev-app:${VERSION}-${BUILD_NUMBER}
                        '''
                    }
                    sh 'sleep 3 && docker ps --filter name=${APP_CONTAINER}'
                }
            }
        }

        stage('7. DAST - OWASP ZAP') {
            steps {
                script {
                    def zapScript = (params.ZAP_MODE == 'full') ? 'zap-full-scan.py -m 2' : 'zap-baseline.py -m 1'
                    sh """
                        docker rm -f zap-scan || true
                        docker run --name zap-scan --network ${DOCKER_NETWORK} ${ZAP_IMAGE} \
                            bash -c "mkdir -p /zap/wrk && ${zapScript} -t http://${APP_CONTAINER}:5000 -r zap-report.html -J zap-report.json -I" || true
                        docker cp zap-scan:/zap/wrk/zap-report.html ${REPORT_DIR}/zap-report.html || true
                        docker cp zap-scan:/zap/wrk/zap-report.json ${REPORT_DIR}/zap-report.json || true
                        docker rm -f zap-scan || true
                    """

                    // Contar alertas por nivel de riesgo desde zap-report.json usando Python del contenedor test
                    def highCount = sh(
                        script: """
                            docker run --rm -v "\$(pwd)/${REPORT_DIR}:/reports" securedev-test:${BUILD_NUMBER} python -c "
import json, os
p = '/reports/zap-report.json'
counts = {'3': 0, '2': 0, '1': 0, '0': 0}
if os.path.exists(p):
    data = json.load(open(p, encoding='utf-8'))
    for site in data.get('site', []):
        for alert in site.get('alerts', []):
            rc = str(alert.get('riskcode', '0'))
            counts[rc] = counts.get(rc, 0) + 1
print(f'ZAP_RESUMEN Altas={counts[\"3\"]} Medias={counts[\"2\"]} Bajas={counts[\"1\"]} Info={counts[\"0\"]}')
" > ${REPORT_DIR}/zap-summary.txt
                            cat ${REPORT_DIR}/zap-summary.txt
                            grep -o 'Altas=[0-9]*' ${REPORT_DIR}/zap-summary.txt | cut -d= -f2
                        """,
                        returnStdout: true
                    ).trim().readLines().last()

                    env.ZAP_HIGH_ALERTS = highCount ?: '0'
                    if (params.VERSION == 'segura' && env.ZAP_HIGH_ALERTS.toInteger() > 0) {
                        unstable("Quality gate DAST: OWASP ZAP detectó ${env.ZAP_HIGH_ALERTS} alertas de riesgo ALTO en versión segura.")
                    }
                }
            }
        }

        stage('8. Reportes y Trazabilidad') {
            steps {
                sh '''
                    ZAP_LINE=$(cat ${REPORT_DIR}/zap-summary.txt 2>/dev/null || echo "ZAP_RESUMEN N/A")
                    cat <<EOF > ${REPORT_DIR}/trazabilidad.txt
Build: #${BUILD_NUMBER}
Fecha: $(date -u +"%Y-%m-%d %H:%M:%S UTC")
Versión: ${VERSION}
Modo ZAP: ${ZAP_MODE}
Commit: ${GIT_COMMIT_SHORT}
Autor: ${GIT_AUTHOR}
Mensaje: ${GIT_MESSAGE}
Imagen: securedev-app:${VERSION}-${BUILD_NUMBER}
${ZAP_LINE}
EOF
                    cat ${REPORT_DIR}/trazabilidad.txt
                '''
                archiveArtifacts artifacts: "${REPORT_DIR}/*", fingerprint: true
                script {
                    try {
                        publishHTML(target: [
                            allowMissing: true,
                            alwaysLinkToLastBuild: true,
                            keepAll: true,
                            reportDir: "${REPORT_DIR}",
                            reportFiles: 'zap-report.html',
                            reportName: 'Reporte OWASP ZAP'
                        ])
                    } catch (Exception e) {
                        echo "Plugin HTML Publisher no instalado; el reporte zap-report.html queda disponible en Artefactos."
                    }
                }
            }
        }
    }

    post {
        always {
            sh 'docker rmi securedev-test:${BUILD_NUMBER} || true'
        }
    }
}
