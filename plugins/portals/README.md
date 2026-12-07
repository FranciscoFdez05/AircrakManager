# Plantillas de portal cautivo

Cada archivo `.html` de esta carpeta es una plantilla seleccionable desde el
modo **Portal cautivo** del Evil Twin. El Evil Twin lista todas las plantillas
y sirve la elegida; el servidor que las muestra es comun y registra lo que se
envia en el formulario.

## Como anadir una plantilla

1. Crea un archivo `mi_portal.html` en esta carpeta.
2. Usa el marcador `__ESSID__` donde quieras que aparezca el nombre de la red;
   se sustituye en tiempo de ejecucion por el ESSID del AP falso.
3. El formulario debe enviar por `POST` a `/login` un campo `password`:

   ```html
   <form method=POST action=/login>
     <input type=password name=password required>
     <button type=submit>Conectar</button>
   </form>
   ```

Lo recibido se guarda en `captures/eviltwin/credenciales.txt`.

## Uso responsable

Las plantillas deben ser **genericas**. No imites la marca, el logotipo ni el
portal de un ISP, fabricante u organizacion real: eso convierte la prueba en
phishing. Usa estos portales solo en auditorias autorizadas sobre redes propias
o con permiso explicito.
