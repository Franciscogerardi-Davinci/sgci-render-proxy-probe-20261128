# Comprobación aislada de Render

No contiene SGCI, base de datos, paquetes de terceros ni credenciales. No importar el Blueprint de SGCI para esta prueba. Publicar únicamente este directorio en un repositorio independiente y desplegarlo como Web Service Free, Virginia, auto-deploy desactivado. Confirmar el plan Free antes de crear. No introducir tarjeta.

Ejecutar `node --test server.test.mjs` y, con la URL propia, `node check.mjs https://URL-PROBE.onrender.com > evidencia-inicial.jsonl`. El cliente valida TLS con las raíces públicas de Node. No enviar cookies, sesiones ni credenciales. La salida no contiene IPs de clientes: usa huellas temporales; solo el peer inmediato se conserva porque es la infraestructura que se necesita identificar. El servidor no registra solicitudes; Render puede conservar sus propios registros según el plan.

Repetir desde dos redes independientes; después de reiniciar, después de un redeploy del mismo commit y después del reposo real del plan Free. No usar pings para impedir el reposo. El endpoint de diagnóstico vence una hora después de cada arranque. Suspender el servicio al terminar; no usarlo como proxy o servicio permanente.

`GET /second-origin` ejecuta la misma matriz desde la red de salida de Render hacia su propio origen público, como segundo origen. Solo se permite una ejecución por arranque; el destino proviene de RENDER_EXTERNAL_URL y nunca del cliente. Las huellas del mismo arranque permiten distinguir ambos orígenes sin registrar IPs personales. No acepta URLs, cuerpos ni credenciales.

La matriz cubre XFF simple/cadena/duplicado/IPv6/inválido, XFP HTTP/lista/duplicado, Forwarded, X-Forwarded-Host y combinación. Comparar peer, longitud/orden de XFF, huellas y XFP con cada baseline del mismo arranque. Las huellas no son comparables entre arranques. No registrar la IP pública de los equipos evaluadores.

**Criterio de avance:** acreditar qué salto identifica al cliente real y que ningún encabezado manipulado puede seleccionarlo o alterar HTTPS; acreditar el peer inmediato y su frontera de acceso mediante documentación/configuración del proveedor, además de las observaciones. Un peer que cambia impide usar la IP única del código aprobado. Una cadena de varios saltos exige analizar el contrato: no elegir primero/último por suposición. Las muestras no garantizan estabilidad futura ni prueban por sí mismas que el listener sea inaccesible directamente. Verificar también redirección HTTP sin seguirla automáticamente e inaccesibilidad pública del puerto interno del servicio propio.

Si el contrato requiere cambiar código de SGCI, abrir PR acotado y detener su publicación hasta revisión. Nunca usar trust proxy=true, rangos arbitrarios ni quitar validaciones. Este probe no autoriza a publicar SGCI por el solo hecho de responder 200.
